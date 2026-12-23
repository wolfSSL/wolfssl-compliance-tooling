#!/usr/bin/env python3
"""Unit tests for central/csaf-publish (unsigned directory layout).

Run:
    python3 -m unittest central/test_csaf_publish.py
"""

import hashlib
import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest
from importlib.machinery import SourceFileLoader

HERE = pathlib.Path(__file__).resolve().parent
PUBLISH = HERE / 'csaf-publish'
VERIFY = HERE / 'csaf-verify'
KEYGEN = HERE / 'csaf-keygen'
GEN = HERE / 'gen-advisory'
TESTDATA = HERE / 'testdata'
EXAMPLE_OVERLAY = HERE / 'advisory-vex-overlay.example.json'


def _load(path, name):
    loader = SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


pub = _load(PUBLISH, 'csaf_publish')
ver = _load(VERIFY, 'csaf_verify')
keygen = _load(KEYGEN, 'csaf_keygen')
ga = _load(GEN, 'ga')


def _sha(path, algo):
    return hashlib.new(algo, path.read_bytes()).hexdigest()


class CanonicalNameTests(unittest.TestCase):
    def test_cve_id(self):
        self.assertEqual(pub.canonical_filename('CVE-2026-5501'),
                         'cve-2026-5501.json')

    def test_bundle_id(self):
        self.assertEqual(pub.canonical_filename('wolfssl-5.9.2'),
                         'wolfssl-5_9_2.json')


class UnsignedPublishTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        self.docs = self.root / 'docs'
        self.out = self.root / 'publish'
        self.docs.mkdir()
        adv = ga.parse_record(json.loads(
            (TESTDATA / 'CVE-2026-5501.json').read_text()))
        ov = json.loads(EXAMPLE_OVERLAY.read_text())
        csaf = ga.generate_csaf([adv], ov, adv['cve'], '2026-01-02T00:00:00Z')
        (self.docs / 'CVE-2026-5501.csaf.json').write_text(
            json.dumps(csaf, indent=2) + '\n')

    def tearDown(self):
        self.tmp.cleanup()

    def _publish(self, extra=()):
        # Drive the CLI through the same argv path CI will use.
        import sys
        argv = sys.argv
        try:
            sys.argv = [
                'csaf-publish',
                '--docs-dir', str(self.docs),
                '--out-root', str(self.out),
                '--base-url', 'https://www.wolfssl.com/.well-known/csaf',
                *extra,
            ]
            pub.main()
        finally:
            sys.argv = argv
        return self.out / '.well-known' / 'csaf'

    def test_layout_hashes_and_self_url(self):
        csaf_root = self._publish()
        dest = csaf_root / 'white' / '2026' / 'cve-2026-5501.json'
        self.assertTrue(dest.is_file())
        doc = json.loads(dest.read_text())
        selfs = [r['url'] for r in doc['document']['references']
                 if r.get('category') == 'self']
        self.assertEqual(
            selfs,
            ['https://www.wolfssl.com/.well-known/csaf/white/2026/cve-2026-5501.json'])
        for algo in ('sha256', 'sha512'):
            side = dest.with_name(dest.name + '.' + algo)
            want = side.read_text().split()[0]
            self.assertEqual(want, _sha(dest, algo))
        index = csaf_root.joinpath('index.txt').read_text().splitlines()
        self.assertEqual(index, ['white/2026/cve-2026-5501.json'])
        md = json.loads((csaf_root / 'provider-metadata.json').read_text())
        self.assertEqual(md['role'], 'csaf_provider')
        self.assertNotIn('public_openpgp_keys', md)
        md_path = csaf_root / 'provider-metadata.json'
        for algo in ('sha256', 'sha512'):
            side = md_path.with_name(md_path.name + '.' + algo)
            self.assertEqual(side.read_text().split()[0], _sha(md_path, algo))

    def _write_vex_sibling(self, cve='CVE-2026-5501'):
        adv = ga.parse_record(json.loads(
            (TESTDATA / f'{cve}.json').read_text()))
        ov = json.loads(EXAMPLE_OVERLAY.read_text())
        cdx = ga.generate_cdx_vex([adv], ov, adv['cve'], '2026-01-02T00:00:00Z')
        (self.docs / f'{cve}.cdx.json').write_text(
            json.dumps(cdx, indent=2) + '\n')

    def test_publish_copies_vex_sibling(self):
        # gen-advisory writes <stem>.cdx.json beside each <stem>.csaf.json.
        # The publisher copies it under the canonical CSAF name, hashed,
        # and keeps it out of index.txt (csaf-fetch derives the path).
        self._write_vex_sibling()
        csaf_root = self._publish()
        doc = csaf_root / 'white' / '2026' / 'cve-2026-5501.json'
        vex = csaf_root / 'white' / '2026' / 'cve-2026-5501.cdx.json'
        self.assertTrue(doc.is_file())
        self.assertTrue(vex.is_file())
        self.assertEqual(vex.read_bytes(),
                         (self.docs / 'CVE-2026-5501.cdx.json').read_bytes())
        for algo in ('sha256', 'sha512'):
            side = vex.with_name(vex.name + '.' + algo)
            self.assertEqual(side.read_text().split()[0], _sha(vex, algo))
        index = (csaf_root / 'index.txt').read_text().splitlines()
        self.assertEqual(index, ['white/2026/cve-2026-5501.json'])
        rows = [ln.split(',')[0] for ln in
                (csaf_root / 'changes.csv').read_text().splitlines() if ln]
        self.assertEqual(rows, ['white/2026/cve-2026-5501.json'])

    def test_publish_keeps_the_copied_vex_file_on_keep(self):
        self._write_vex_sibling()
        csaf_root = self._publish()
        vex = csaf_root / 'white' / '2026' / 'cve-2026-5501.cdx.json'
        before = vex.read_bytes()
        # A .asc from a previous signed run must not survive the rewrite.
        vex.with_name(vex.name + '.asc').write_text('stale\n')
        self._publish(extra=['--keep'])
        self.assertEqual(vex.read_bytes(), before)
        self.assertFalse(vex.with_name(vex.name + '.asc').exists())
        self.assertNotIn('.cdx.json', (csaf_root / 'index.txt').read_text())

    def test_vex_rel_rejects_non_csaf_paths(self):
        # csaf-fetch.vex_rel raises FetchError here; the publisher must not
        # turn a bad path into csaf_root / None. canonical_filename() cannot
        # produce such a path today, so this is a guard against drift.
        for bad in ('white/2026/x.cdx.json', 'white/2026/x.txt'):
            with self.assertRaises(ValueError):
                pub.vex_rel(bad)

    def test_publish_warns_when_vex_sibling_missing(self):
        # A docs directory without the .cdx.json sibling still publishes,
        # but says so: the monthly csaf-fetch --vex check fails on those.
        import contextlib
        import io
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            csaf_root = self._publish()
        self.assertIn('no .cdx.json VEX sibling', err.getvalue())
        self.assertIn('white/2026/cve-2026-5501.json', err.getvalue())
        vex = csaf_root / 'white' / '2026' / 'cve-2026-5501.cdx.json'
        self.assertFalse(vex.exists())

    def test_unsigned_keep_drops_signatures_of_rewritten_files(self):
        import contextlib
        import io
        # First run publishes with the VEX sibling, so the copied .cdx.json,
        # its hash sidecars and a stale .asc all exist in the tree.
        self._write_vex_sibling()
        csaf_root = self._publish()
        doc = csaf_root / 'white' / '2026' / 'cve-2026-5501.json'
        vex = csaf_root / 'white' / '2026' / 'cve-2026-5501.cdx.json'
        vex.with_name(vex.name + '.asc').write_text('OLD\n')
        kept = csaf_root / 'white' / '2026' / 'cve-1999-0001.json'
        kept.write_text('{}\n')
        (csaf_root / 'index.txt').write_text(
            'white/2026/cve-2026-5501.json\n'
            'white/2026/cve-1999-0001.json\n')
        doc_asc = doc.with_name(doc.name + '.asc')
        kept_asc = kept.with_name(kept.name + '.asc')
        md_asc = (csaf_root / 'provider-metadata.json').with_name(
            'provider-metadata.json.asc')
        for path in (doc_asc, kept_asc, md_asc):
            path.write_text('OLD\n')
        # The second run loses the VEX sibling: the copied .cdx.json and its
        # sidecars from the first run must not survive beside the rewritten
        # document, serving a VEX for a previous version.
        (self.docs / 'CVE-2026-5501.cdx.json').unlink()
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self._publish(extra=['--keep'])
        self.assertFalse(doc_asc.exists())
        self.assertFalse(md_asc.exists())
        self.assertTrue(kept.is_file())
        self.assertEqual(kept_asc.read_text(), 'OLD\n')
        for suffix in ('', '.sha256', '.sha512', '.asc'):
            self.assertFalse(vex.with_name(vex.name + suffix).exists())
        self.assertIn('no .cdx.json VEX sibling', err.getvalue())
        self.assertIn('stale copies from a previous run were removed',
                      err.getvalue())

    def test_keep_leaves_the_vex_file(self):
        # --keep must not delete VEX files: the copied sibling survives the
        # second run, and an orphan .cdx.json (no CSAF document beside it,
        # not in index.txt) is skipped by _drop_unindexed.
        self._write_vex_sibling()
        csaf_root = self._publish()
        year = csaf_root / 'white' / '2026'
        cdx = year / 'cve-2026-5501.cdx.json'
        before = cdx.read_bytes()
        orphan = year / 'cve-1999-0001.cdx.json'
        orphan.write_text('{"bomFormat":"CycloneDX"}\n')
        stale = year / 'cve-1999-0001.json'
        stale.write_text('{}\n')
        self._publish(extra=['--keep'])
        self.assertEqual(cdx.read_bytes(), before)
        self.assertEqual(orphan.read_text(), '{"bomFormat":"CycloneDX"}\n')
        self.assertFalse(stale.exists())
        self.assertNotIn('.cdx.json', (csaf_root / 'index.txt').read_text())

    def test_keep_fails_when_an_indexed_file_is_missing(self):
        csaf_root = self._publish()
        doc = csaf_root / 'white' / '2026' / 'cve-2026-5501.json'
        before = doc.read_bytes()
        index = csaf_root / 'index.txt'
        listed = (
            'white/2026/cve-2026-5501.json\n'
            'white/2026/missing.json\n')
        index.write_text(listed)
        with self.assertRaises(SystemExit) as cm:
            self._publish(extra=['--keep'])
        self.assertIn('missing.json', str(cm.exception))
        self.assertIn('Nothing was written', str(cm.exception))
        self.assertEqual(doc.read_bytes(), before)
        self.assertEqual(index.read_text(), listed)

    def test_keep_records_a_file_that_has_no_changes_row(self):
        csaf_root = self._publish()
        kept = csaf_root / 'white' / '2026' / 'cve-1999-0001.json'
        kept.write_text('{}\n')
        (csaf_root / 'index.txt').write_text(
            'white/2026/cve-2026-5501.json\n'
            'white/2026/cve-1999-0001.json\n')
        (csaf_root / 'changes.csv').write_text(
            'white/2026/cve-2026-5501.json,2026-01-02T00:00:00Z\n')
        saved = os.environ.get('SOURCE_DATE_EPOCH')
        os.environ['SOURCE_DATE_EPOCH'] = '1700000000'
        try:
            self._publish(extra=['--keep'])
        finally:
            if saved is None:
                os.environ.pop('SOURCE_DATE_EPOCH', None)
            else:
                os.environ['SOURCE_DATE_EPOCH'] = saved
        self.assertIn(
            'white/2026/cve-1999-0001.json,2023-11-14T22:13:20Z',
            (csaf_root / 'changes.csv').read_text())
        self.assertTrue(kept.is_file())

    def test_unsigned_keep_refuses_metadata_that_lists_a_key(self):
        csaf_root = self._publish()
        md = csaf_root / 'provider-metadata.json'
        data = json.loads(md.read_text())
        data['public_openpgp_keys'] = [{
            'fingerprint': 'ABCDEF0123456789ABCDEF0123456789ABCDEF01',
            'url': 'https://www.wolfssl.com/.well-known/csaf/openpgp-key.asc',
        }]
        md.write_text(json.dumps(data, indent=2) + '\n')
        before = md.read_text()
        asc = md.with_name('provider-metadata.json.asc')
        asc.write_text('OLD\n')
        with self.assertRaises(SystemExit) as cm:
            self._publish(extra=['--keep'])
        self.assertIn('ABCDEF0123456789ABCDEF0123456789ABCDEF01', str(cm.exception))
        self.assertEqual(md.read_text(), before)
        self.assertEqual(asc.read_text(), 'OLD\n')

    def test_keep_warns_when_the_tree_has_no_index(self):
        import contextlib
        import io
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self._publish(extra=['--keep'])
        self.assertIn('no index.txt', err.getvalue())

    def test_rerun_drops_stale_files(self):
        csaf_root = self._publish()
        stale = csaf_root / 'white' / '2026' / 'cve-1999-0001.json'
        stale.parent.mkdir(parents=True, exist_ok=True)
        stale.write_text('{}\n')
        self._publish()
        self.assertFalse(stale.exists())
        json_docs = sorted(p.name for p in (csaf_root / 'white' / '2026').glob('*.json'))
        self.assertEqual(json_docs, ['cve-2026-5501.json'])

    def test_keep_adds_a_document_and_drops_an_unindexed_file(self):
        csaf_root = self._publish()
        kept = csaf_root / 'white' / '2026' / 'cve-2026-5501.json'
        kept_hash = _sha(kept, 'sha256')
        docs2 = self.root / 'docs2'
        docs2.mkdir()
        second = json.loads((self.docs / 'CVE-2026-5501.csaf.json').read_text())
        second['document']['tracking']['id'] = 'CVE-2026-5999'
        (docs2 / 'CVE-2026-5999.csaf.json').write_text(
            json.dumps(second, indent=2) + '\n')
        stale = csaf_root / 'white' / '2026' / 'cve-1999-0001.json'
        stale.write_text('{}\n')
        import sys
        argv = sys.argv
        try:
            sys.argv = [
                'csaf-publish',
                '--docs-dir', str(docs2),
                '--out-root', str(self.out),
                '--base-url', 'https://www.wolfssl.com/.well-known/csaf',
                '--keep',
            ]
            pub.main()
        finally:
            sys.argv = argv
        self.assertTrue(kept.is_file())
        self.assertEqual(_sha(kept, 'sha256'), kept_hash)
        self.assertTrue((csaf_root / 'white' / '2026' / 'cve-2026-5999.json').is_file())
        self.assertFalse(stale.exists())
        index = (csaf_root / 'index.txt').read_text().splitlines()
        self.assertEqual(index, [
            'white/2026/cve-2026-5501.json',
            'white/2026/cve-2026-5999.json',
        ])
        changes = (csaf_root / 'changes.csv').read_text()
        self.assertIn('white/2026/cve-2026-5501.json', changes)
        self.assertIn('white/2026/cve-2026-5999.json', changes)

    def test_source_date_epoch_pins_metadata_timestamp(self):
        saved = os.environ.get('SOURCE_DATE_EPOCH')
        os.environ['SOURCE_DATE_EPOCH'] = '1700000000'
        try:
            csaf_root = self._publish()
        finally:
            if saved is None:
                os.environ.pop('SOURCE_DATE_EPOCH', None)
            else:
                os.environ['SOURCE_DATE_EPOCH'] = saved
        md = json.loads((csaf_root / 'provider-metadata.json').read_text())
        self.assertEqual(md['last_updated'], '2023-11-14T22:13:20Z')

    def test_case_colliding_tracking_ids_fail(self):
        # A second document whose tracking id differs only in case must not
        # silently overwrite the first canonical filename.
        first = json.loads((self.docs / 'CVE-2026-5501.csaf.json').read_text())
        (self.docs / 'CVE-2026-5501.csaf.json').unlink()
        one = json.loads(json.dumps(first))
        one['document']['tracking']['id'] = 'WolfSSL-SA-1'
        two = json.loads(json.dumps(first))
        two['document']['tracking']['id'] = 'wolfssl-sa-1'
        (self.docs / 'one.csaf.json').write_text(json.dumps(one, indent=2) + '\n')
        (self.docs / 'two.csaf.json').write_text(json.dumps(two, indent=2) + '\n')
        with self.assertRaises(SystemExit) as cm:
            self._publish()
        self.assertIn('canonicalize', str(cm.exception))

    def test_unsigned_verify_walks_index(self):
        csaf_root = self._publish()
        import sys
        argv = sys.argv
        try:
            sys.argv = ['csaf-verify', '--root', str(csaf_root)]
            with self.assertRaises(SystemExit) as cm:
                ver.main()
            self.assertEqual(cm.exception.code, 0)
        finally:
            sys.argv = argv

    def test_verify_ignores_sibling_vex_file(self):
        csaf_root = self._publish()
        vex = csaf_root / 'white' / '2026' / 'cve-2026-5501.cdx.json'
        vex.write_text('{}\n')
        import sys
        argv = sys.argv
        try:
            sys.argv = ['csaf-verify', '--root', str(csaf_root)]
            with self.assertRaises(SystemExit) as cm:
                ver.main()
            self.assertEqual(cm.exception.code, 0)
        finally:
            sys.argv = argv

    def test_verify_rejects_an_unindexed_json_file(self):
        csaf_root = self._publish()
        extra = csaf_root / 'white' / '2026' / 'extra.json'
        extra.write_text('{}\n')
        import sys
        argv = sys.argv
        try:
            sys.argv = ['csaf-verify', '--root', str(csaf_root)]
            with self.assertRaises(SystemExit) as cm:
                ver.main()
            self.assertEqual(cm.exception.code, 1)
        finally:
            sys.argv = argv

    def test_verify_detects_index_without_file(self):
        csaf_root = self._publish()
        index = csaf_root / 'index.txt'
        index.write_text(index.read_text() + 'white/2026/cve-1999-0001.json\n')
        import sys
        argv = sys.argv
        try:
            sys.argv = ['csaf-verify', '--root', str(csaf_root)]
            with self.assertRaises(SystemExit) as cm:
                ver.main()
            self.assertEqual(cm.exception.code, 1)
        finally:
            sys.argv = argv


_FAKE_GPG = """#!/usr/bin/env python3
import os, sys
log = os.environ.get('GPG_ARGV_LOG')
if log:
    with open(log, 'a', encoding='utf-8') as fh:
        fh.write('\\t'.join(sys.argv[1:]) + '\\n')
args = sys.argv[1:]
if '--export-secret-keys' in args:
    sys.stderr.write('refusing to export a secret key\\n')
    sys.exit(3)
if '--fingerprint' in args:
    primary = 'ABCDEF0123456789ABCDEF0123456789ABCDEF01'
    sub = '1111111111111111111111111111111111111111'
    key = args[-1].upper()
    if key == sub:
        sys.stdout.write(
            'fpr:::::::::' + primary + ':\\n'
            'fpr:::::::::' + sub + ':\\n')
    else:
        sys.stdout.write('fpr:::::::::' + primary + ':\\n')
    sys.exit(0)
if '--export' in args:
    sys.stdout.buffer.write(b'-----BEGIN PGP PUBLIC KEY BLOCK-----\\n\\n')
    sys.exit(0)
if '--detach-sign' in args:
    out = args[args.index('--output') + 1]
    with open(out, 'w', encoding='utf-8') as fh:
        fh.write('-----BEGIN PGP SIGNATURE-----\\n\\n')
    sys.exit(0)
sys.stderr.write('unexpected gpg args\\n')
sys.exit(2)
"""


class GpgSignTests(unittest.TestCase):
    def test_parse_primary_fingerprint(self):
        text = (
            'pub:u:255:22:5CA29677::::::::\n'
            'fpr:::::::::abcdef0123456789abcdef0123456789abcdef01:\n'
            'sub:u:255:18:::::::::\n'
            'fpr:::::::::1111111111111111111111111111111111111111:\n'
        )
        self.assertEqual(
            pub.parse_gpg_fingerprints(text),
            ['ABCDEF0123456789ABCDEF0123456789ABCDEF01',
             '1111111111111111111111111111111111111111'])

    def test_subkey_fingerprint_is_rejected(self):
        found = [
            'ABCDEF0123456789ABCDEF0123456789ABCDEF01',
            '1111111111111111111111111111111111111111',
        ]
        primary = found[0]
        self.assertEqual(pub.select_primary_fingerprint(primary, found), primary)
        with self.assertRaises(SystemExit) as cm:
            pub.select_primary_fingerprint(found[1], found)
        self.assertIn('subkey fingerprint', str(cm.exception))
        self.assertIn(primary, str(cm.exception))

    def test_rejects_a_key_that_is_not_a_fingerprint(self):
        with self.assertRaises(SystemExit):
            pub.validate_gpg_key('--export-secret-keys')
        with self.assertRaises(SystemExit):
            pub.validate_gpg_key('../secret.asc')
        for short in ('5CA29677', '5CA296775CA29677', '0x5CA29677'):
            with self.assertRaises(SystemExit) as cm:
                pub.validate_gpg_key(short)
            self.assertIn('40-hex', str(cm.exception))

    def test_accepts_a_40_hex_fingerprint(self):
        fp = 'abcdef0123456789abcdef0123456789abcdef01'
        self.assertEqual(pub.validate_gpg_key(fp), fp.upper())
        self.assertEqual(pub.validate_gpg_key('0x' + fp), fp.upper())

    def test_gpg_key_signs_with_the_keyring(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bindir = root / 'bin'
            bindir.mkdir()
            gpg = bindir / 'gpg'
            gpg.write_text(_FAKE_GPG)
            gpg.chmod(0o755)
            log = root / 'gpg-argv.log'
            docs = root / 'docs'
            docs.mkdir()
            adv = ga.parse_record(json.loads(
                (TESTDATA / 'CVE-2026-5501.json').read_text()))
            ov = json.loads(EXAMPLE_OVERLAY.read_text())
            csaf = ga.generate_csaf(
                [adv], ov, adv['cve'], '2026-01-02T00:00:00Z')
            (docs / 'CVE-2026-5501.csaf.json').write_text(
                json.dumps(csaf, indent=2) + '\n')
            # The VEX sibling must be signed like the document: the rollout
            # runs the signed path, so cover signer() on the .cdx.json too.
            cdx = ga.generate_cdx_vex(
                [adv], ov, adv['cve'], '2026-01-02T00:00:00Z')
            (docs / 'CVE-2026-5501.cdx.json').write_text(
                json.dumps(cdx, indent=2) + '\n')
            out = root / 'publish'
            saved_path = os.environ.get('PATH')
            saved_log = os.environ.get('GPG_ARGV_LOG')
            os.environ['PATH'] = str(bindir) + os.pathsep + (saved_path or '')
            os.environ['GPG_ARGV_LOG'] = str(log)
            import sys
            argv = sys.argv
            try:
                sys.argv = [
                    'csaf-publish',
                    '--docs-dir', str(docs),
                    '--out-root', str(out),
                    '--gpg-key', 'ABCDEF0123456789ABCDEF0123456789ABCDEF01',
                ]
                pub.main()
            finally:
                sys.argv = argv
                if saved_path is None:
                    os.environ.pop('PATH', None)
                else:
                    os.environ['PATH'] = saved_path
                if saved_log is None:
                    os.environ.pop('GPG_ARGV_LOG', None)
                else:
                    os.environ['GPG_ARGV_LOG'] = saved_log

            csaf_root = out / '.well-known' / 'csaf'
            doc = csaf_root / 'white' / '2026' / 'cve-2026-5501.json'
            self.assertTrue((doc.with_name(doc.name + '.asc')).is_file())
            vex = doc.with_name('cve-2026-5501.cdx.json')
            self.assertTrue(vex.is_file())
            self.assertTrue((vex.with_name(vex.name + '.asc')).is_file())
            for algo in ('sha256', 'sha512'):
                self.assertTrue(
                    vex.with_name(vex.name + '.' + algo).is_file())
            self.assertTrue(any(
                '--detach-sign' in ln and 'cve-2026-5501.cdx.json' in ln
                for ln in log.read_text().splitlines()))
            md = csaf_root / 'provider-metadata.json'
            self.assertTrue((md.with_name(md.name + '.asc')).is_file())
            meta = json.loads(md.read_text())
            self.assertEqual(
                meta['public_openpgp_keys'][0]['fingerprint'],
                'ABCDEF0123456789ABCDEF0123456789ABCDEF01')
            pubkey = (csaf_root / 'openpgp-key.asc').read_text()
            self.assertIn('BEGIN PGP PUBLIC KEY BLOCK', pubkey)
            recorded = log.read_text()
            self.assertNotIn('export-secret-keys', recorded)
            self.assertNotIn('--default-key', recorded)
            self.assertIn(
                '--local-user\tABCDEF0123456789ABCDEF0123456789ABCDEF01'
                '\t--detach-sign',
                recorded)
            self.assertIn(
                '--export\tABCDEF0123456789ABCDEF0123456789ABCDEF01',
                recorded)

    def test_main_rejects_a_short_key_id_before_gpg(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bindir = root / 'bin'
            bindir.mkdir()
            gpg = bindir / 'gpg'
            gpg.write_text(_FAKE_GPG)
            gpg.chmod(0o755)
            log = root / 'gpg-argv.log'
            docs = root / 'docs'
            _write_sample_csaf(docs)
            out = root / 'publish'
            saved_path = os.environ.get('PATH')
            saved_log = os.environ.get('GPG_ARGV_LOG')
            os.environ['PATH'] = str(bindir) + os.pathsep + (saved_path or '')
            os.environ['GPG_ARGV_LOG'] = str(log)
            import sys
            argv = sys.argv
            try:
                sys.argv = [
                    'csaf-publish',
                    '--docs-dir', str(docs),
                    '--out-root', str(out),
                    '--gpg-key', '5CA29677',
                ]
                with self.assertRaises(SystemExit) as cm:
                    pub.main()
                self.assertIn('40-hex', str(cm.exception))
            finally:
                sys.argv = argv
                if saved_path is None:
                    os.environ.pop('PATH', None)
                else:
                    os.environ['PATH'] = saved_path
                if saved_log is None:
                    os.environ.pop('GPG_ARGV_LOG', None)
                else:
                    os.environ['GPG_ARGV_LOG'] = saved_log
            self.assertFalse(log.exists())

    def test_main_rejects_a_subkey_fingerprint(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bindir = root / 'bin'
            bindir.mkdir()
            gpg = bindir / 'gpg'
            gpg.write_text(_FAKE_GPG)
            gpg.chmod(0o755)
            log = root / 'gpg-argv.log'
            docs = root / 'docs'
            _write_sample_csaf(docs)
            out = root / 'publish'
            saved_path = os.environ.get('PATH')
            saved_log = os.environ.get('GPG_ARGV_LOG')
            os.environ['PATH'] = str(bindir) + os.pathsep + (saved_path or '')
            os.environ['GPG_ARGV_LOG'] = str(log)
            import sys
            argv = sys.argv
            sub = '1111111111111111111111111111111111111111'
            try:
                sys.argv = [
                    'csaf-publish',
                    '--docs-dir', str(docs),
                    '--out-root', str(out),
                    '--gpg-key', sub,
                ]
                with self.assertRaises(SystemExit) as cm:
                    pub.main()
                self.assertIn('subkey fingerprint', str(cm.exception))
            finally:
                sys.argv = argv
                if saved_path is None:
                    os.environ.pop('PATH', None)
                else:
                    os.environ['PATH'] = saved_path
                if saved_log is None:
                    os.environ.pop('GPG_ARGV_LOG', None)
                else:
                    os.environ['GPG_ARGV_LOG'] = saved_log
            recorded = log.read_text()
            self.assertIn('--fingerprint', recorded)
            self.assertNotIn('--detach-sign', recorded)
            self.assertNotIn('--export', recorded)

    def test_gpg_key_and_key_file_together_fail(self):
        import sys
        argv = sys.argv
        try:
            sys.argv = [
                'csaf-publish',
                '--gpg-key', 'ABCDEF0123456789ABCDEF0123456789ABCDEF01',
                '--key-file', '/tmp/secret.asc',
                '--docs-dir', '/tmp/does-not-matter']
            with self.assertRaises(SystemExit) as cm:
                pub.main()
            self.assertIn('only one', str(cm.exception))
        finally:
            sys.argv = argv


def _write_sample_csaf(docs):
    docs.mkdir(parents=True, exist_ok=True)
    adv = ga.parse_record(json.loads(
        (TESTDATA / 'CVE-2026-5501.json').read_text()))
    ov = json.loads(EXAMPLE_OVERLAY.read_text())
    csaf = ga.generate_csaf([adv], ov, adv['cve'], '2026-01-02T00:00:00Z')
    (docs / 'CVE-2026-5501.csaf.json').write_text(json.dumps(csaf, indent=2) + '\n')


class RealGpgRoundTripTests(unittest.TestCase):
    def test_publish_signs_and_gpg_verifies(self):
        if shutil.which('gpg') is None:
            self.skipTest('gpg is not installed')
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            home = root / 'gnupg'
            home.mkdir(mode=0o700)
            home.chmod(0o700)
            (home / 'gpg.conf').write_text('batch\nno-tty\n')
            saved_home = os.environ.get('GNUPGHOME')
            os.environ['GNUPGHOME'] = str(home)
            try:
                gen = subprocess.run(
                    ['gpg', '--batch', '--homedir', str(home), '--generate-key'],
                    input=(
                        '%no-protection\n'
                        'Key-Type: RSA\n'
                        'Key-Length: 2048\n'
                        'Key-Usage: sign\n'
                        'Name-Real: CSAF Test\n'
                        'Name-Email: csaf-test@example.invalid\n'
                        'Expire-Date: 0\n'
                        '%commit\n'
                    ),
                    text=True, capture_output=True, check=False)
                self.assertEqual(gen.returncode, 0, gen.stderr)
                shown = subprocess.run(
                    ['gpg', '--batch', '--homedir', str(home),
                     '--with-colons', '--fingerprint'],
                    capture_output=True, text=True, check=False)
                self.assertEqual(shown.returncode, 0, shown.stderr)
                fingerprints = pub.parse_gpg_fingerprints(shown.stdout)
                self.assertEqual(len(fingerprints[0]), 40, shown.stdout)
                fingerprint = fingerprints[0]

                docs = root / 'docs'
                _write_sample_csaf(docs)
                out = root / 'publish'
                import sys
                argv = sys.argv
                try:
                    sys.argv = [
                        'csaf-publish',
                        '--docs-dir', str(docs),
                        '--out-root', str(out),
                        '--gpg-key', fingerprint,
                    ]
                    pub.main()
                finally:
                    sys.argv = argv

                csaf_root = out / '.well-known' / 'csaf'
                doc = csaf_root / 'white' / '2026' / 'cve-2026-5501.json'
                for path in (doc, csaf_root / 'provider-metadata.json'):
                    asc = path.with_name(path.name + '.asc')
                    verified = subprocess.run(
                        ['gpg', '--batch', '--homedir', str(home),
                         '--verify', str(asc), str(path)],
                        capture_output=True, text=True, check=False)
                    self.assertEqual(verified.returncode, 0, verified.stderr)
                meta = json.loads(
                    (csaf_root / 'provider-metadata.json').read_text())
                self.assertEqual(
                    meta['public_openpgp_keys'][0]['fingerprint'],
                    fingerprint)

                try:
                    import pgpy  # noqa: F401
                except ImportError:
                    return
                try:
                    sys.argv = [
                        'csaf-verify', '--root', str(csaf_root),
                        '--fingerprint', fingerprint,
                    ]
                    with self.assertRaises(SystemExit) as cm:
                        ver.main()
                    self.assertEqual(cm.exception.code, 0)
                finally:
                    sys.argv = argv
            finally:
                subprocess.run(
                    ['gpgconf', '--homedir', str(home), '--kill', 'gpg-agent'],
                    check=False, capture_output=True)
                if saved_home is None:
                    os.environ.pop('GNUPGHOME', None)
                else:
                    os.environ['GNUPGHOME'] = saved_home


class KeygenPermTests(unittest.TestCase):
    def test_secret_written_mode_0600(self):
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d) / 'secret.asc'
            keygen.write_secret(str(path), 'SECRET\n')
            mode = path.stat().st_mode & 0o777
            self.assertEqual(mode, 0o600)


if __name__ == '__main__':
    unittest.main()
