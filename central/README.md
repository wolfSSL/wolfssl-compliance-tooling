# central/

These tools run for wolfSSL only. Do not vendor them into a product.

- `gen-advisory` — the CSAF 2.0 and CycloneDX VEX generator. A bundle id
  `wolfssl-<version>` loads exactly the records named in
  `advisories/releases/<version>/cves` from `--records-dir`. The JSON
  files stay in `advisories/records`. An explicit `--cve-record` list
  must still match that pin, and the command writes nothing when it
  does not. Per-CVE documents, with no release bundle id, still use
  every record in `--records-dir`.
- `advisory-completeness` — the release gate. Each product release is one
  directory under `advisories/releases/<version>/` (`cves`, `ChangeLog.md`,
  optional `prior-release.cves`, `mentions.cves`, `supplemental.cves`).
  CI loops those directories; it does not name a version.

      python3 central/advisory-completeness --release-dir advisories/releases/5.9.2

      python3 central/advisory-completeness --release 5.9.2 \
          --changelog ../wolfssl/ChangeLog.md

  It checks completeness only; it cannot judge whether a determination is
  correct — that is human analysis. Count ChangeLog bullets of the form
  `* [High] CVE-…` as members. The tool also computes a loose set of every
  CVE id in the Vulnerabilities section and fails if the strict rule dropped
  an id that is not listed in `mentions.cves`. `supplemental.cves` holds ids
  fixed in this release but not a ChangeLog bullet here (late disclosure).
  `--release` must match the CVE-list path when both flags are set.
- `advisory-overlay-draft` — write missing overlay keys from the ChangeLog.
  It does not publish. It leaves an existing key unchanged unless you pass
  `--replace`, which rewrites that key in the file (one copy). Read every
  REVIEW line, then run `advisory-completeness`.

  A macro is recorded when it sits next to a gate (`--enable-foo (MACRO)`,
  `(MACRO / --enable-foo)`, `define MACRO`). "MACRO is defined" is not a
  gate. Put one machine line on a bullet when the prose is not that shape.
  `defines=` with no names means the default build is affected, and the
  script does not guess. A line that starts with `VEX:` is machine input.
  The prefix has no space before the colon. `vex:` and `VEX :` stop the
  command and write nothing. Spaces around commas are allowed. One machine
  line per bullet. A second `VEX:` line stops the command and writes nothing.
  Any other shape stops the command and writes nothing.

      VEX: fixed=5.9.4; defines=HAVE_ALPN
      VEX: fixed=5.9.4; defines=HAVE_ALPN, OPENSSL_EXTRA
      VEX: fixed=5.9.4; defines=

      python3 central/advisory-overlay-draft --release 5.9.4 \
          --changelog ../wolfssl/ChangeLog.md

      python3 central/advisory-overlay-draft --release 5.9.4 \
          --changelog ../wolfssl/ChangeLog.md --dry-run

      python3 central/advisory-overlay-draft --release 5.9.4 \
          --changelog ../wolfssl/ChangeLog.md --replace
- `csaf-publish` — assemble the `.well-known/csaf` directory (hashes, index,
  provider-metadata, optional OpenPGP signatures). `--gpg-key` takes the full
  40-hex primary fingerprint and signs with the gpg keyring
  (`gpg --local-user --armor --detach-sign`). `--default-key` is not used:
  an unusable key must fail, not fall back to another key. A short key id
  is rejected. A subkey fingerprint is rejected. Pass the primary
  fingerprint. The secret key is not written to a file. `--key-file` is the
  pgpy path for a test key.
  Sign at deploy, not in git. Honors `SOURCE_DATE_EPOCH`.
- `csaf-verify` — consumer-side check. Walks `index.txt` and hash sidecars.
  Signature checks require `--fingerprint` matching provider-metadata.json.
- `csaf-fetch` — download a published provider directory by `index.txt`.
  The folder URL returns 403, so this does not list the folder. A monthly
  workflow runs this against the website and then runs `csaf-verify`.
  It does not pass `--fingerprint` until the site publishes `.asc` files.

      python3 central/csaf-fetch \
          --url https://www.wolfssl.com/.well-known/csaf \
          --out /tmp/csaf
      python3 central/csaf-verify --root /tmp/csaf

  `csaf-publish` copies each document's `.cdx.json` VEX sibling into the
  tree beside it, so newly published documents carry a `name.cdx.json`.
  Documents published before that change have no VEX sibling yet and need a
  republish (issue #59); until then `--vex` stops on the first missing file
  and `csaf-verify` never runs. Check VEX on its own:

      python3 central/csaf-fetch \
          --url https://www.wolfssl.com/.well-known/csaf \
          --out /tmp/csaf-vex \
          --vex

  `--vex` also fetches `name.cdx.json` beside each CSAF file. The command
  fails when that file is missing, when its CVE ids differ, or when a CVSS
  v4 or v3.1 score is not a number from 0 to 10. `csaf-verify` skips
  `*.cdx.json`. Those files are not CSAF documents and they are not in
  `index.txt`.
- `advisory-vex-overlay.schema.json` — the per-CVE overlay schema.
- `advisory-vex-overlay.example.json` — an overlay example.

- `release-advisory` — one wolfSSL release, in two runs. The name is not
  `wolfssl-compliance-tooling.sh`. That path is the SBOM driver.

      python3 central/release-advisory draft --release 5.9.4 \
          --changelog ../wolfssl/ChangeLog.md

  `draft` writes missing overlay lines and stops. Read every REVIEW line.
  `advisory-completeness` does not judge the determination.

      python3 central/release-advisory publish --release 5.9.4 \
          --changelog ../wolfssl/ChangeLog.md \
          --gpg-key <40-hex primary fingerprint>

  `publish` checks completeness, writes the bundle and the per-CVE
  documents, and adds them to the provider tree (`csaf-publish --keep`).
  Signing is `--gpg-key`. A separate `gpg --armor --detach-sign` does not
  update `provider-metadata.json`. The command then prints the copy to the
  website and the GitHub release update.

  Only wolfSSL is accepted. One product per run. Other products stay in
  the provider tree because `--keep` does not rebuild it from this release
  alone.

The advisory tool is already multi-product. It keys the PURL and the CPE per
product. The security team makes the advisory from CVE records. No product needs
a build step for advisories.
