# wolfSSL Release 5.9.6 (December 18, 2026)

Release 5.9.6 has been developed according to wolfSSL's development and QA
process (see link below) and successfully passed the quality criteria.
https://www.wolfssl.com/about/wolfssl-software-development-process-quality-assurance

PR stands for Pull Request, and PR \<NUMBER\> references a GitHub pull request number where the code change was added.

## Vulnerabilities

* [High] CVE-2026-150191
  `wolfSSL_X509_verify_cert()` loads each candidate issuer as a temporary CA and then checks the link against every CA still loaded. A stale temporary CA lets a forged leaf verify under a real intermediate and a trusted root. This is `OPENSSL_EXTRA` only (--enable-opensslextra, --enable-opensslall, or --enable-all) and only if making calls directly to `wolfSSL_X509_verify_cert()`. The native TLS/DTLS handshake path is not affected. Affected wolfSSL versions are 5.8.4 through 5.9.4. Found by the Anthropic OSS Scanner (finding ANT-2026-T2LM64M0). Fixed in PR 11834.

* [High] CVE-2026-150192
  `wolfSSL_clear()` resets the peer ephemeral-key flags and leaves the previous peer certificate public key in its slot. The next handshake on that same WOLFSSL object can accept a peer that does not hold the key for the certificate it presents. This affects all previous versions of wolfSSL, but only applications that reuse the WOLFSSL object through `wolfSSL_clear()`. Found by the Anthropic OSS Scanner (finding ANT-2026-WWMSUTT1). Fixed in PR 11835.

* [High] CVE-2026-155377
  A flaw existed in the linuxkm (wolfSSL Linux kernel module) `km_pkcs1_sign()` and `km_pkcs1pad_sign()` implementations that could result in a kernel stack buffer overflow. The linuxkm pkcs1 sign implementations checked the input digest length was bounded by the RSA key size, but not that it matched exactly the specific digest size. If an attacker passed an oversized digest length via the Linux keyctl facility, then linuxkm pkcs1 sign would overwrite a 64-byte stack buffer in `wc_EncodeSignature()`. Only affects builds with --enable-linuxkm-lkcapi-register=all or --enable-linuxkm-lkcapi-register=rsa. Both the linuxkm pkcs1 implementations and `wc_EncodeSignature()` were hardened in the fix. The linuxkm code path affected is in wolfSSL versions 5.8.0 through 5.9.4. Thanks to Owais for the report. Fixed in PR 12107.

* [Med] CVE-2026-154341
  When processing a cert chain with alt cert chain enabled, `ASN_NO_SIGNER_E` and `ASN_SELF_SIGNED_E` were properly ignored but cleared any previous verification errors stored on the ssl object. This caused applications using the OpenSSL pattern of checking the ssl object for errors after verification with `SSL_get_verify_result()` to get an incorrect `X509_V_OK`. This affects wolfSSL with --enable-opensslextra + --enable-altcertchains (e.g. nginx and Apple native trust store configurations). Affected wolfSSL versions are 4.1.0 through 5.9.4. Found by the Anthropic OSS Scanner (finding ANT-2026-MPN4R7ZT). Fixed in PR 12024.

* [Med] CVE-2026-118098
  In wolfSSL 5.9.4 and earlier versions the portable software AES implementation uses T-table (and S-box) lookups whose memory access pattern depends on secret key and state bytes. On targets where memory access timing is data-dependent like microcontrollers with a flash accelerator or line/row latch, or any cached memory, the final-round lookups leak enough timing information to recover the AES key by cache-collision correlation (Bonneau-Mironov). The weakness is in the AES block primitive, so it underlies every software-AES mode (ECB, CBC, CTR, GCM, CCM, GCM-SIV); practical exploitability is highest for direct/low-level AES usage (ECB/CBC, or an application that exposes an encryption or decryption oracle) where an attacker observes per-operation timing and the AES input/output. Exploitation over TLS is substantially harder: a TLS record batches many AES blocks so per-block timing is not individually observable, GCM/CCM (CTR-based) only exposes the AES output where plaintext is known, and the per-session ephemeral key confines an attacker to a single session's traces. Attacks have been demonstrated with physical/local access and through a local network switch; no internet-remote recovery has been demonstrated. Hardware-AES backends, builds using `WOLFSSL_AES_TOUCH_LINES` (constant-time masked cache-line scan), and bit-sliced AES are not affected. Thanks to Colin O'Flynn for the report. Fixed in PR 11814.

* [Med] CVE-2026-154324
  When wolfSSL is built with --enable-pkcs7 and an application verifies a detached PKCS#7/CMS signature through `wc_PKCS7_VerifySignedData()` or `wc_PKCS7_VerifySignedData_ex()`, the functions can return success without verifying any signature. The compatibility function `wolfSSL_PKCS7_verify()` is not affected, nor are applications that call `wc_PKCS7_AllowDegenerate(pkcs7, 0)` before verifying or that require `pkcs7->verifyCert` to be non-NULL after a successful return. As a workaround, call `wc_PKCS7_AllowDegenerate(pkcs7, 0)` before verifying and, as an additional check, confirm that `pkcs7->verifyCert` is non-NULL after a successful return. Affected wolfSSL versions are 5.9.4 and earlier. Found by the Anthropic OSS Scanner (finding ANT-2026-ST27MLWN). Fixed in PR 12353.

* [Med] CVE-2026-151701
  PKCS#7/CMS SignedData verification (`wc_PKCS7_VerifySignedData()`/`_ex()`, --enable-pkcs7) silently ignored caller-supplied content (`pkcs7->content`/`contentSz`) when the bundle carried embedded eContent, verifying the signature against the embedded content and returning success for content the caller never supplied. Verification now fails and returns `SIG_VERIFY_E` on mismatch. wolfSSL versions 5.7.0 through 5.9.4 are affected. Thanks to @007bsd for the report. Fixed in PR 12100.

* [Med] CVE-2026-154343
  Incomplete reset of session-ticket resumption state on reused server connections enables forged resumption with attacker-known keys. If a malicious client knows that a server uses `wolfSSL_clear()` and requires client authentication, it can keep sending ClientHello requests and eventually be let in because it connected to a wolfSSL object that has the resuming flag set. Zephyr TLS sockets are believed to be affected by this. Affected wolfSSL versions are 5.9.4 and earlier. Thanks to ByteRay Ltd for the report. Fixed in PR 11600.

* [Med] CVE-2026-153398
  In wolfSSL 3.12.0 through 5.9.4, when built with STM32 CubeMX HAL hardware cryptographic offload (`WOLFSSL_STM32_CUBEMX`), wolfCrypt passes 32-bit byte lengths directly into ST's `uint16_t` Size HAL CRYP parameters without chunking across single-shot AES-CBC, AES-GCM, multi-block AES-ECB, DES, and 3DES calls. Any single-shot input of 65,536 bytes or more silently wraps modulo 65,536 while wolfCrypt still returns 0, leaving bytes past sz % 65536 unencrypted in-place or unprocessed out-of-place. In AES-GCM, ST's HAL also computes the authentication tag over only the truncated byte count, allowing an attacker who intercepts a valid ciphertext and tag on a single-shot caller such as CMS AuthEnvelopedData or HPKE to append multiples of 65,536 bytes while `wc_AesGcmDecrypt()` still returns 0. Software builds, `WOLFSSL_STM32_BARE`, Standard Peripheral Library builds, FIPS-validated modules, TLS and DTLS (16 KiB records), standard Secure Boot, and streaming APIs are unaffected. Thanks to Abhinav Agarwal @abhinavagarwal07 for the report. Fixed in PR 12626.

* [Low] CVE-2026-154342
  Client-certificate authentication bypass on session resumption: peerAuthGood is granted from ticket possession alone. The session in the cache is not tied to a specific `WOLFSSL_CTX` object, meaning there isn't any guarantee that the same rules are being applied. It is believed that lighttpd, nginx, stunnel and haproxy are affected by this. Affected wolfSSL versions are 5.9.4 and earlier. Thanks to ByteRay Ltd for the report. Fixed in PR 11600.

* [Low] CVE-2026-154296
  `wolfSSL_X509_check_email()` ignores email SANs. The OpenSSL compatibility API checks only the subject DN's emailAddress, never the rfc822Name SANs, diverging from OpenSSL and RFC 5280/6125, while its siblings `check_host()`/`check_ip_asc()` in the same file are SAN-aware. This is in the same invariant family as CVE-2026-89134 and has been present since wolfSSL version 4.8.0. Thanks to Mark Tamas (v1rtu3x) for the report. Fixed in PR 11928.

* [Low] CVE-2026-154295
  Renegotiation continuity relies on the subject-name hash only. The TLS 1.2 secure-renegotiation check compares a hash of the subject DN rather than the certificate or key, so a peer can switch to a different key for the same DN mid-session without triggering `SCR_DIFFERENT_CERT_E`. This is in the same invariant family as CVE-2026-93302 and has been present since 2014. Thanks to Mark Tamas (v1rtu3x) for the report. Fixed in PR 11939.

* [Low] CVE-2026-122046
  The ML-KEM assembly used on a Cortex-M3 was not side-channel resistant. The UMULL instruction on a Cortex-M3 takes different amounts of time to execute depending on operand values. Affected wolfSSL versions are 5.8.0 through 5.9.4. Thanks to Sebastien Riou for the report. Fixed in PR 11652.

* [Low] CVE-2026-154291
  When verifying a PKCS7 bundle and using NOVERIFY + NOINTERN, wolfSSL will accept a bundle that is signed by an untrusted signer, whereas OpenSSL rejects it. Affected wolfSSL versions are 5.9.4 and earlier. Thanks to Anil Mylevahanan for the report. Fixed in PR 11947.

* [Low] CVE-2026-121726
  An attacker with a copy of any validly signed PKCS#7 SignedData message that carries a messageDigest attribute can, without the signing key, retag the eContent OCTET STRING to a SEQUENCE and append their own bytes after the original element, because the legacy PKCS#7 "ANY" path hashed only the first element's value but returned the whole eContent region as `pkcs7->content`. Verification still succeeds, so the application receives the signed bytes plus the unsigned appended bytes under one "signature OK" result. Any consumer that trusts the returned length and parses the content loosely, such as line by line, then acts on attacker-controlled data as if the signer had vouched for it. Affects wolfSSL versions 5.6.4 through 5.9.4. Thanks to Jeroen Robben for the report. Fixed in PR 11963.

* [Low] CVE-2026-124215
  In wolfSSL 5.9.0 through 5.9.4 built with Intel QuickAssist support (--enable-asynccrypt --with-intelqa), `wc_DhAgree()` offloaded to QAT skipped the peer public value checks that the software path makes, so peer values of 0, 1, p-1 and p were accepted and could give a zero or one shared secret. When the shared secret was all zeros, `IntelQaDhAgreeCallback()` also read one byte past the output buffer while trimming leading zeros. No out-of-bounds write and no large copy occurs. In TLS the issue is reachable only by a malicious TLS 1.2 server sending non-prime DH parameters to a client that has turned off the default DH parameter check, or by an application that calls `wc_DhAgree()` directly with untrusted values on a QAT device. Builds without Intel QuickAssist are not affected. Thanks to Md. Raisul Islam Mobin for the report. Fixed in PR 12029.

* [Low] CVE-2026-110038
  The OCSP responder certificate's signature previously was not properly checked. The OCSP responder feature is off by default. wolfSSL versions before 5.9.4 are affected. Thanks to Satoru Kanno (GMO CONNECT Inc. / GMO Internet Group, Inc.) for the report. Fixed in PR 11195.

* [Low] CVE-2026-154344
  When built with both the fixed-point ECC cache (`FP_ECC`) and with custom curves (`WOLFSSL_CUSTOM_CURVES`) enabled, wolfSSL previously looked up cached ECC points by their coordinates alone, without checking which curve they belonged to. Neither of these build options is on by default. By not checking the curve, a public key with explicitly specified curve parameters could therefore leave a cache entry that was later reused for a different curve sharing the same point, causing incorrect ECC results and potentially allowing signature or certificate verification to be bypassed. Affects wolfSSL versions 5.9.4 and earlier. Found by the Anthropic OSS Scanner (finding ANT-2026-99DUO6FL). Fixed in PR 11852.

* [Low] CVE-2026-151872
  When handling an anonymous (`DH_anon`) cipher suite, a TLS 1.2 or DTLS 1.2 client accepts an incoming server Certificate message despite RFC specifications prohibiting servers from transmitting certificates in anonymous exchanges. This affects anonymous suite support builds (`HAVE_ANON`) in wolfSSL versions 5.9.4 and earlier, and it has to be explicitly enabled at runtime. Found by the Anthropic OSS Scanner (finding ANT-2026-KPJEHIUE). Fixed in PR 12529.
