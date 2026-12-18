# PQ TLS Watch

A small macOS app that checks your domains' TLS configuration against NIST's post-quantum guidance and shows the results as a matrix. It ships with its own OpenSSL, so nothing else needs to be installed to run it.

For each domain it tests:

| Column | What is checked |
|---|---|
| TLS versions | Which of TLS 1.3, 1.2, 1.1 and 1.0 the server accepts |
| PQ key exchange | Whether the server accepts the ML-KEM hybrid groups `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`, and which group it picks by default (`*`) |
| AES-256 | Whether `TLS_AES_256_GCM_SHA384` is offered |
| TLS 1.2 ciphers | `OK`, `CBC` (non-AEAD ciphers accepted) or `NOPFS` (static-RSA key exchange accepted, so no forward secrecy) |
| Cert key / signature / PQ cert | Certificate key type and size, signature algorithm, and whether it is ML-DSA or SLH-DSA |
| Days left, Chain | Certificate expiry and chain validation |
| HSTS | `Strict-Transport-Security` with a max-age of at least one year |

Each domain gets one verdict:

- **FULL-PQ**: ML-KEM key exchange and a post-quantum (ML-DSA or SLH-DSA) certificate.
- **PQ-KEX-READY**: TLS 1.3 with ML-KEM hybrid key exchange, no TLS 1.0/1.1 and forward secrecy only. The certificate is still RSA or ECDSA.
- **PARTIAL**: ML-KEM is offered, but legacy protocols or ciphers without forward secrecy remain.
- **NOT-PQ**: no post-quantum key exchange.
- **UNREACHABLE / NO-DNS**: the handshake failed or the name doesn't resolve.

The verdicts follow FIPS 203 (ML-KEM), FIPS 204/205 (ML-DSA, SLH-DSA), SP 800-52r2 (TLS configuration), SP 800-227 (hybrid key exchange during the transition) and NIST IR 8547, which deprecates RSA and elliptic-curve algorithms after 2030 and disallows them after 2035.

## Features

- Domain list you can edit in the app, collapsed by default.
- Recheck all domains (⌘R) or one row at a time; six domains are checked in parallel.
- An ⓘ button on each row opens an explanation of that domain's result. It looks up who serves the domain, the certificate issuer and expiry, and exactly which legacy protocols and ciphers are accepted. It lists findings and gives fixes for the detected server (Cloudflare, nginx, Apache, AWS load balancer or generic), and the report can be copied.
- Checks every domain when the app opens and daily at 08:00. If the Mac is asleep at 08:00, the check runs when it wakes.
- Menu bar item with a summary (`PQ 3✓ 2!`). It keeps the app running after the window is closed, so the daily check still happens.
- Notifications when a domain's verdict changes.
- Optional Open at Login.

Data is stored in `~/Library/Application Support/PQ TLS Watch/`: `state.json` holds the domain list and last results, and `domains.txt` holds a plain list.

## Install

Download the `.dmg` from [Releases](../../releases), open it and drag **PQ TLS Watch** to **Applications**.

Release builds are ad-hoc signed, not notarized, so on first launch macOS shows *"PQ TLS Watch" Not Opened*. Click **Done** (not Move to Trash), then either:

- open **System Settings → Privacy & Security**, click **Open Anyway** next to the message about PQ TLS Watch, and confirm with your password; or
- run `xattr -dr com.apple.quarantine "/Applications/PQ TLS Watch.app"` in Terminal.

After that the app opens normally.

The minimum macOS version is the one the bundled OpenSSL was built for: it's whatever macOS the build machine runs. The app runs on Apple silicon only.

## Build from source

You need:

- Xcode or the Xcode Command Line Tools (Swift 5.9 or later)
- Homebrew `openssl@3`, version 3.5 or later (`brew install openssl@3`). It's only needed to build; the app carries its own copy.

```sh
./build.sh                  # builds build/PQ TLS Watch.app and build/PQ-TLS-Watch-1.0.0.dmg
VERSION=1.2.0 ./build.sh    # set the version
```

`build.sh` compiles the app, copies the OpenSSL binary and its `libssl` and `libcrypto` libraries into the app, points them at each other with `install_name_tool`, adds a CA bundle, signs everything ad-hoc and packs the disk image.

Pushing a tag such as `v1.2.0` runs [.github/workflows/release.yml](.github/workflows/release.yml), which builds the disk image on a GitHub macOS runner and attaches it to a release.

## Command-line use

The checks are done by [Resources/tls-pq-check.sh](Resources/tls-pq-check.sh), which also works on its own with OpenSSL 3.5 or later:

```sh
Resources/tls-pq-check.sh -f domains.txt            # matrix in the terminal, plus CSV and Markdown reports
Resources/tls-pq-check.sh -f domains.txt -j 10 -t 5 -o reports
```

It exits with code 1 if any reachable domain is `PARTIAL` or `NOT-PQ`, so it can be used in CI.

## Limitations

- Only port 443 is checked.
- Hosts that reject the handshake, for example behind an IP allow-list, show as `UNREACHABLE` and can't be assessed.
- Probes run from your Mac, so results reflect what your network path sees.

## License

MIT, see [LICENSE](LICENSE). Release builds include OpenSSL, which is licensed under the Apache License 2.0.
