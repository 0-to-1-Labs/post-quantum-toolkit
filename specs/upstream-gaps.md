# Upstream gaps

One entry per gap. Each entry has the evidence, a link, and a patch outline.
Status values: `found` (not reported yet), `reported`, `patch sent`, `merged`, `declined`.
Search the upstream tracker for a duplicate before you report. That search is not done yet for UG-1, UG-2, UG-3, UG-5, and UG-6.

## UG-1 Caddy: no log field or placeholder for the negotiated group

- **Project:** caddyserver/caddy. **Status:** found. **Blocks:** IMG-R5 for `pqtk-caddy`, MON-R2 for Caddy.
- **Evidence (2026-12-02):** Caddy 2.11.9. The access log `tls` object holds `resumed`, `version`, `cipher_suite`, `proto`, `server_name`, and `ech`.
  `{http.request.tls.curve}` and similar names do not expand. Source: `modules/caddyhttp/marshalers.go` and `modules/caddyhttp/replacer.go` at tag `v2.11.9`.
- **Patch outline:** Go `tls.ConnectionState` has a `CurveID` field (reported for Go 1.25 and later; confirm in the Go source).
  Add `curve` to the `LoggableTLSConnState` encoder and a `{http.request.tls.curve}` placeholder. Print the name from `tls.CurveID.String()`.
- **Size:** small.

## UG-2 Caddy: `curves` rejects `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`

- **Project:** caddyserver/caddy. **Status:** found. **Blocks:** the full `compat` and `pq-required` lists, and `cnsa`, on `pqtk-caddy`.
- **Evidence (2026-12-02):** Caddy 2.11.9 on Go 1.27.3 fails `caddy validate` with "Wrong curve name or curve not supported" for `secp256r1mlkem768` and `secp384r1mlkem1024`.
  `SupportedCurves` in `modules/caddytls/values.go` at `v2.11.9` lists `x25519mlkem768`, `x25519`, `secp256r1`, `secp384r1`, `secp521r1`.
  Traefik 3.8.0 on Go 1.27.4 negotiates both groups, so the Go runtime has them.
- **Patch outline:** add the two `tls.CurveID` constants to `SupportedCurves`. Add a test.
- **Size:** small.

## UG-3 Traefik: no access log field for the negotiated group

- **Project:** traefik/traefik. **Status:** found. **Blocks:** a Traefik parser in spec 06, GEN-R9 for Traefik.
- **Evidence (2026-12-02):** `pkg/middlewares/accesslog/logdata.go` at tag `v3.8.0` defines `TLSVersion`, `TLSCipher`, and `TLSClientSubject` only.
- **Patch outline:** add a `TLSCurve` field from `tls.ConnectionState.CurveID`.
- **Size:** small.

## UG-4 tlsref configurator (former Mozilla SSL Configuration Generator)

- **Project:** tlsref/configurator. **Status:** found. An upstream issue exists: tlsref #23 (open since 2026-10-03).
- **Gap A: group preference.** The output joins groups with `:`. On OpenSSL 3.5 a client that sends only a classical key share then gets a classical group.
  **Evidence:** our nginx test in `00-context.md` section 4.2.1 reproduces it and shows that `/` fixes it.
  **Patch outline:** when OpenSSL is 3.5 or later, emit `X25519MLKEM768/X25519:prime256v1:secp384r1` for nginx, HAProxy, and Apache. Attach the handshake evidence to tlsref #23 first.
- **Gap B: Envoy has no template.** Envoy also needs an explicit `ecdh_curves` list for a hybrid group. Medium size.
- **Gap C: the OpenSSL 3.5 gate also applies to Caddy and Traefik,** which use Go. Reported by a source read; the effect on output is not verified.
- **Contribution notes:** one maintainer reviews. Outside pull requests wait for months. Open an issue first, keep each patch small, and state plainly how the patch was written and tested.

## UG-5 Apache httpd: no `mod_ssl` variable for the negotiated group

- **Project:** Apache httpd. **Status:** found, not confirmed. **Blocks:** GEN-R9 for Apache, an Apache parser in spec 06.
- **Evidence (2026-12-02):** httpd 2.4.71 with OpenSSL 3.5.9. `%{SSL_CURVE}x` and `%{SSL_SERVER_TEMP_KEY}x` print `-` on a hybrid and on a P-384 handshake.
  The `mod_ssl` variable list in the source is not read yet. Read it before you report.
- **Patch outline:** add an `SSL_GROUP` variable from `SSL_get0_group_name()` (OpenSSL 3.2 and later).
- **Size:** small to medium.

## UG-6 Envoy: `ecdh_curves` rejects `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`; documentation of defaults

- **Project:** envoyproxy/envoy. **Status:** found. **Blocks:** the full profile lists and `cnsa` on `pqtk-envoy`.
- **Evidence (2026-12-02):** Envoy 1.39.6 fails config validation for both names. It accepts `X25519MLKEM768`, `MLKEM1024`, and `P-521`.
  The cause can be BoringSSL, which Envoy does not control. Check BoringSSL group support before you report.
- **Second point:** the default list has no hybrid group (`X25519`, `P-256` per `common.proto` at `v1.39.6`; a test confirms a classical result).
  A default change is a policy question for Envoy. Ask in an issue; do not send a patch first.
- **Size:** unknown.

## UG-7 pqcscan: small robustness fixes

- **Project:** anvilsecure/pqcscan. **Status:** found. **Blocks:** nothing. This project uses pqcscan as a cross-check only.
- **Evidence (source read at commit `fc74c82`, 2026-12-02):** unknown SSH key exchange names are dropped from the output (`pqcscan/src/ssh.rs`);
  SSH and TLS each use one fixed-size read with no reassembly; the exit code is 0 when a target fails to resolve; timeouts are fixed.
- **Patch outline:** four separate small patches: report unknown names, loop the reads, exit non-zero on a scan error, add timeout flags.
- **Note:** negotiated-group reporting is not a small patch. pqcscan sends an empty key share and completes no handshake. See spec 11.

## UG-8 rustls: no `SecP384r1MLKEM1024` key exchange group

- **Project:** rustls/rustls. **Status:** declined once. **Blocks:** a full `cnsa` check in the probe (PRB-R14).
- **Evidence (2026-12-02):** rustls 0.23.47 and `0.24.0-dev.3` ship seven groups in `crypto::aws_lc_rs::kx_group`; `SecP384r1MLKEM1024` is not one.
  The `Hybrid` type is `pub(crate)`. Pull request https://github.com/rustls/rustls/pull/3293 was closed unmerged on 2026-10-01.
  The maintainer said a user can implement `SupportedKxGroup`. This project does not do that: it is cryptographic glue code (hard rule 1).
- **Next step:** do not reopen the same patch. Ask in an issue whether RFC 10024 publication and the NSA advisory of 2026-12-01 change the decision. Read the pull request discussion first.
- **Also missing:** `secp521r1` and finite-field groups. No upstream issue found (one title search only).

## UG-9 Caddy (Go) and Envoy (BoringSSL): TLS 1.3 cipher suites are not configurable

- **Projects:** Go `crypto/tls`, BoringSSL. **Status:** found; a patch is not expected to be accepted. **Blocks:** the full cipher policy (IMG-R22) on `pqtk-caddy` and `pqtk-envoy`.
- **Evidence (2026-12-03):** Caddy 2.11.9 with `ciphers` and Envoy 1.39.6 with `cipher_suites`, both limited to AES-256-GCM and ChaCha20-Poly1305.
  An OpenSSL 3.5.9 client that offers only `TLS_AES_128_GCM_SHA256` completes a TLS 1.3 handshake with both. Caddy also selects AES-128 for a default OpenSSL client.
- **Next step:** read the upstream position of each library first; both are reported to fix the list on purpose. Do not send a patch.
  A smaller request can fit: ask Go to prefer AES-256 when the client order permits. Decide after the read.

## UG-10 nginx: `ssl_ecdh_curve` in a non-default `server` block has no effect, and nginx prints no warning

- **Project:** nginx. **Status:** found; not reported. **Blocks:** nothing. The generator comment and the image design avoid it.
- **Evidence (T, 2026-12-04; nginx 1.31.10 and 1.30.8 with OpenSSL 3.5.9):** two `server` blocks on one listen socket.
  The default server has `ssl_ecdh_curve secp384r1`; the server for `b.test` has `ssl_ecdh_curve X25519MLKEM768`.
  A client that sends the server name `b.test` gets `secp384r1`. A client that offers only `X25519MLKEM768` with that name gets alert 40.
  With the two values exchanged, every name gets `X25519MLKEM768`.
- **Effect:** an administrator who adds a hybrid group to one virtual host gets no PQ key exchange and no message.
- **Next step:** read the nginx documentation and the open tickets for this directive first. Then propose a documentation sentence for `ssl_ecdh_curve`, and ask whether a config-test warning is acceptable.

## UG-11 Sigstore and cosign: no released PQ signature

- **Project:** sigstore/cosign and the Sigstore public instance. **Status:** found; upstream works on it. **Blocks:** a PQ release signature (spec 01, "Limits of the signature"; IMG-R10).
- **Evidence (P, 2026-12-04):** cosign 3.1.6 offers ECDSA and RSA only (`doc/cosign_sign-blob.md`, `pkg/cosign/keys.go` at the tag). Every key of the public instance is classical (the `root-signing` repository; the public deployment spec).
  ML-DSA is experimental in Fulcio 1.10.1, the timestamp authority 2.2.0, and rekor-tiles 2.4.0. The cosign work is issue 5269 and pull request 5270, both open. The Sigstore blog of 2026-10-02 targets mid-2027 for a production PQ instance.
  Sigstore has no plan for SLH-DSA or for a hybrid signature (`protobuf-specs`, the PQC design document).
- **Next step:** no patch from this project. Watch the cosign issue. When a released cosign signs with ML-DSA against a production instance, run a rehearsal and change the release workflow. Offer a test report from the rehearsal to the issue.
- **Size:** none now.

## UG-12 GitHub Container Registry: no immutable tags

- **Project:** GitHub Packages. **Status:** found; not reported by this project. **Blocks:** nothing. A digest pin covers it.
- **Evidence (2026-12-04):** the GHCR docs name no immutable tag setting (P for the silence). A community discussion asks for it (github.com/orgs/community/discussions/181783, opened 2025-12-12; S). Docker Hub has the setting (P).
- **Next step:** add a comment with the use case to the discussion. Keep the digest in the signed `DIGESTS` file.
- **Size:** none.

## UG-13 rustls (rustls-webpki, aws-lc-rs): no SLH-DSA certificate signature verification

- **Project:** rustls/webpki and aws/aws-lc-rs. **Status:** found; not reported. **Blocks:** `pqtk-probe tls --verify-cert` against a chain with an SLH-DSA root (PKI-R1, PKI-R14); a rustls client in such a fleet.
- **Evidence (T, 2026-12-04):** rustls 0.23.47 with aws-lc-rs. Against a chain with an `SLH-DSA-SHA2-256s` root the probe fails with `UnsupportedSignatureAlgorithmContext` for the OID 2.16.840.1.101.3.4.3.24. Against a chain with an ML-DSA-87 root it passes. An OpenSSL 3.5.9 client verifies both chains.
  P: `webpki::aws_lc_rs` lists ML-DSA-44, -65, and -87 and no SLH-DSA; AWS-LC 5.15.0 has no SLH-DSA (`00-context.md` section 4.6).
- **Next step:** read the rustls and aws-lc-rs issue lists for SLH-DSA first. The work starts in AWS-LC (the algorithm), then aws-lc-rs, then webpki. Ask upstream for the plan; send no patch that holds cryptography.
- **Size:** large, and not in this project.

## UG-14 Go 1.27.4 and OpenSSL servers: no handshake with an ML-DSA certificate chain

- **Projects:** golang/go (`crypto/tls`) and openssl/openssl. **Status:** found; cause known; not reported. **Blocks:** a Go 1.27.4 client against nginx or HAProxy with an ML-DSA private PKI (PKI-R2); the backend hop of a Caddy that is built with Go 1.27.4 or later.
- **Evidence (P and T, 2026-12-05):** `src/crypto/tls/common.go` at tag `go1.27.4`: "Omit ML-DSA from signature_algorithms_cert in Go 1.27 to work around non-compliant middleboxes. See https://go.dev/issue/82536." The tag `go1.27.3` has no such code. The issue says: "Go 1.28 will drop the extension entirely."
  Effect: a Go 1.27.4 client with default settings fails against `pqtk-nginx`, `pqtk-haproxy`, and `openssl s_server` (OpenSSL 3.5.9) with an ML-DSA chain. The server logs "no suitable signature algorithm". The same client passes against `pqtk-caddy` and `pqtk-envoy` with the same chain.
  RFC 8446 section 4.2.3 says that a server that has no chain for the indicated algorithms "SHOULD continue the handshake" with a chain of its choice. OpenSSL stops. Not checked: an OpenSSL setting that changes this.
- **Next step:** search the OpenSSL issue list for `signature_algorithms_cert` and ML-DSA, and the OpenSSL docs for a setting. Test Go 1.28 when it is released. Report to OpenSSL with the trace if no issue exists. No report to Go: the behavior is a documented decision.
- **Size:** not known.

## UG-15 Envoy: the default client offer has no ML-DSA signature algorithm

- **Project:** envoyproxy/envoy. **Status:** found; the image has a workaround; not reported. **Blocks:** nothing (IMG-R39).
- **Evidence (T, 2026-12-05):** Envoy 1.39.6 as a TLS client (an upstream cluster). Its default `signature_algorithms` offer is classical only and holds `rsa_pkcs1_sha1`. An OpenSSL 3.5.9 server with an ML-DSA certificate answers "no suitable signature algorithm". With `signature_algorithms: [mldsa65, mldsa87, mldsa44, …]` in `tls_params`, the handshake completes. The names `ML-DSA-65` and `slhdsa_sha2_256s` are refused at config load.
- **Next step:** read the Envoy docs and issues for the default list. Propose ML-DSA in the default, or a documentation line for `signature_algorithms`.
- **Size:** small.

## UG-16 Java: no ML-DSA signature algorithm in the default client offer

- **Projects:** OpenJDK and Bouncy Castle. **Status:** found; a setting exists for Bouncy Castle; not reported. **Blocks:** a Java client with default settings in a fleet with an ML-DSA private PKI (PKI-R2).
- **Evidence (T, 2026-12-05):** JDK 25.0.5 `HttpClient` with the JDK provider, and the same client with the BC and BCJSSE providers 1.87. Each one fails against a server with an ML-DSA chain with a handshake failure alert; the Bouncy Castle client offers no ML-DSA entry in `signature_algorithms`. Both pass with the classical control chain.
  With `-Djdk.tls.client.SignatureSchemes=mldsa65,mldsa87,mldsa44,…`, the Bouncy Castle client passes against all four images. The same property has no effect with the JDK provider.
  With a chain under an `SLH-DSA-SHA2-256s` root, the Bouncy Castle client fails for another reason: "Handshake message length exceeds the maximum: certificate(11), 37624 > 32768".
- **Next step:** read the JDK release notes for ML-DSA in TLS, and the BCJSSE documentation for the handshake message limit. The docs of this project give the property for Bouncy Castle.
- **Size:** none for this project.

## UG-17 HAProxy: no setting to prefer an ML-DSA certificate over an ECDSA one

- **Project:** haproxy/haproxy. **Status:** found; cause known; not reported. **Blocks:** nothing. It shapes the dual-chain transition (spec 08, Part 3; PKI-R18).
- **Evidence (T and P, 2026-12-05):** HAProxy 3.3.19 with an ECDSA P-384 certificate and an ML-DSA-65 certificate for one name. A client that offers ML-DSA and ECDSA signature algorithms gets the ECDSA certificate. A client that offers ML-DSA only gets the ML-DSA certificate. Test: `tests/e2e/test_pki_dual.py`.
  The cause is in `ssl_sock_choose_sni_ctx` (`src/ssl_clienthello.c`, tag `v3.3.19`): the function keeps one ECDSA, one RSA, and one "anonymous" certificate per name, and takes them in that fixed order. An ML-DSA certificate is in the third class. The callback reads the client's signature algorithms for RSA and ECDSA only.
  A second fact, which is documented behavior and no gap: with two `crt` entries, a client with no server name gets the first entry only. Two `default-crt` entries give the selection by algorithm to that client also (T).
- **Next step:** search the HAProxy issue list and the mailing list for ML-DSA certificate selection. Test HAProxy 3.4 and 3.5. Propose a class for PQ signature keys that the function takes first when the client offers a matching algorithm.
- **Size:** medium (inference).

## UG-18 Envoy: no access log value for the served certificate, and the certificate order matters

- **Project:** envoyproxy/envoy. **Status:** found; not reported. **Blocks:** the log field `tls_cert_sig` of `pqtk-envoy` with two certificates (IMG-R41): the field is absent there.
- **Evidence (T, 2026-12-05, Envoy 1.39.6):** the access log command operators with `DOWNSTREAM_LOCAL_` and `DOWNSTREAM_TLS_` in the binary are the subject and the SAN values of the local certificate, the cipher, the group, the version, and the session ID. None gives the key type or the signature algorithm of the served certificate, or the signature scheme of the handshake.
  A second fact: with an ECDSA certificate first and an ML-DSA certificate second in `tls_certificates`, Envoy answers a client that offers ML-DSA only with a handshake failure alert. With the ML-DSA certificate first, each kind of client gets its certificate. Test: `tests/e2e/test_image_second_cert.py`; the image puts the PQ certificate first.
- **Next step:** read the Envoy docs for a certificate selector setting and for the order rule. Propose an access log operator for the signature scheme of the handshake, as nginx has with `$ssl_sigalg`.
- **Size:** small (inference).

## UG-19 dev-sec `ssh_hardening`: no drop-in mode, and no current hybrid key exchange

- **Project:** dev-sec/ansible-collection-hardening, role `ssh_hardening`. **Status:** found; not reported. **Blocks:** reuse of the role for spec 07 (SSH-R2, SSH-R17).
- **Evidence (P, the role files on `master`, read 2026-12-05):** `tasks/hardening.yml` writes the main file ("Create sshd_config and set permissions to root/600", `dest: "{{ ssh_server_config_file }}"`). The newest key exchange list in `vars/main.yml` is `ssh_kex_85_default`: `sntrup761x25519-sha512@openssh.com`, then `curve25519-sha256@libssh.org` and `diffie-hellman-group-exchange-sha256`. No list has `mlkem768x25519-sha256`. No file names `ssh-mldsa44-ed25519`.
- **Next step:** propose a list for OpenSSH 9.9 and later with `mlkem768x25519-sha256` first, and an option for a hybrid-only list. A drop-in mode is a larger change; ask the maintainers first.
- **Size:** small for the list; large for the drop-in mode (inference).

## UG-20 crypto-policies of release 9: the policy `DEFAULT` removes each hybrid SSH key exchange

- **Project:** the `crypto-policies` package of RHEL 9, as Rocky Linux 9 and Amazon Linux 2023 ship it. **Status:** found; not reported. **Blocks:** nothing; the role adds a policy module (SSH-R18).
- **Evidence (T, 2026-12-05):** OpenSSH 9.9p1 of both distributions knows `mlkem768x25519-sha256` and the two `sntrup761` names (`ssh -Q kex`). With the policy `DEFAULT`, `sshd -T` and `ssh -G` show no hybrid algorithm. The vendor module `PQ` adds `mlkem768x25519-sha256`. Release 10 (AlmaLinux 10) has the ML-KEM hybrids first in `DEFAULT`, and its policy language has no `sntrup761`.
- **Next step:** find out whether release 9 plans the same default as release 10. If not, propose it in the vendor's tracker.
- **Size:** not known.

## UG-21 crypto-policies of Fedora 45: the wrong name for the PQ SSH key type, and no PQ type in the default lists

- **Project:** the `crypto-policies` package of Fedora (`crypto-policies-20260713-2.gitc42da77.fc45`). **Status:** found; not reported. **Blocks:** the PQ host key and a PQ user key through the policy on Fedora 45 (SSH-R25).
- **Evidence (T, 2026-12-06, Fedora 45, OpenSSH 10.6p1):** `policygenerators/openssh.py` maps `MLDSA44-ED25519` to `ssh-mldsa44-ed25519@openssh.com`. That is the experimental name of OpenSSH 10.4; OpenSSH 10.6 has `ssh-mldsa44-ed25519`. A module with `sign@openssh-server = +MLDSA44-ED25519` gives a back-end file that `sshd -t` refuses: "Bad key types". With the policy `DEFAULT`, the server offers no PQ host key type with the key file present, and refuses a PQ user key.
  A second fact, cause not found: the Fedora 45 client does not offer `ssh-mldsa44-ed25519` in its key exchange message with the system config, also with `-o HostKeyAlgorithms=ssh-mldsa44-ed25519,ssh-ed25519`. With `-F none` it offers the type.
- **Next step:** report the name to the Fedora crypto-policies tracker, with the `sshd -t` output. Find the cause of the client fact first (the policy file of the client, or a patch of the package).
- **Size:** small for the name (inference).

## UG-22 Traefik: no TLS options for a Gateway API listener

- **Project:** Traefik (`traefik/traefik`, v3.8.0). **Status:** found; not reported. **Blocks:** a Gateway of Traefik that refuses classical key exchange (K8S-R1 for `pq-required`).
- **Evidence (T, 2026-12-06, Traefik v3.8.0, chart 43.1.0, Gateway API v1.7.0, kind):** a Gateway listener negotiates `X25519MLKEM768` with a client that offers it, and `X25519` with a classical client. A `TLSOption` with the name `default` and `curvePreferences: [CurveP384]` changes a connection with an unknown server name, and does not change the Gateway listener.
  **Evidence (P, the source of v3.8.0):** `pkg/provider/kubernetes/gateway/kubernetes.go` makes one `tls.Options` object per HTTPS listener with `SetDefaults()` and names it in the router. A comment there says: "The listener TLS options (listener.TLS.Options) have to be part of it once supported."
  With an `Ingress` and the annotation `router.tls.options`, a `TLSOption` with `curvePreferences: [X25519MLKEM768]` works (T).
- **Next step:** look for an open issue. Propose that the Gateway provider reads the TLS options of the listener (`spec.listeners[].tls.options`), or a `TLSOption` reference.
- **Size:** medium (inference).

## UG-23 Contour: no hybrid group, and no setting for the group list

- **Project:** Contour (`projectcontour/contour`, v1.33.8, with Envoy v1.38.9). **Status:** found; not reported. **Blocks:** PQ key exchange at a Gateway or an Ingress of Contour (K8S-R1).
- **Evidence (T, 2026-12-06, the Gateway provisioner of v1.33.8, kind):** a Gateway listener negotiates `X25519`. A client that offers hybrid and PQ groups only gets the alert `handshake_failure`. The TLS settings of `ContourConfiguration` and `ContourDeployment` (`envoy.listener.tls`) have `minimumProtocolVersion`, `maximumProtocolVersion`, and `cipherSuites` only.
- **Next step:** look for an open issue. Propose a field for the ECDH curves of the listener, as Envoy Gateway has (`ecdhCurves`); Envoy has the setting.
- **Size:** small to medium (inference).

## UG-24 Cilium Gateway API: no hybrid group, and no setting for the group list

- **Project:** Cilium (`cilium/cilium`, v1.20.5, with cilium-envoy on Envoy 1.39.6). **Status:** found; not reported. **Blocks:** PQ key exchange at a Gateway of Cilium (K8S-R1).
- **Evidence (T, 2026-12-06, chart 1.20.5 with `gatewayAPI.enabled=true` and `kubeProxyReplacement=true`, kind):** a Gateway listener negotiates `X25519`. A client that offers hybrid and PQ groups only gets the alert `handshake_failure`. No CRD of the install has a field `ecdhCurves`, and the Helm values have no key with "curve" or "ecdh".
  Not tested: a `CiliumEnvoyConfig` that replaces the listener. That is a second listener config, not a setting of the Gateway.
- **Next step:** look for an open issue. Propose a TLS setting for the Gateway listeners with the ECDH curves; Envoy has the setting.
- **Size:** medium (inference).
