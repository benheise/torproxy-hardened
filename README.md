# torproxy-hardened

A Tor SOCKS5 proxy container built on [Arti](https://gitlab.torproject.org/tpo/core/arti), the Tor Project's Rust implementation of Tor, running as a single process on Chainguard's `glibc-dynamic` base. It replaces `avpnusr/torprivoxy:latest-debian` for clients that use SOCKS5 only.

The image has no shell and no package manager, and runs as UID 65532. It works with a read-only root filesystem, all capabilities dropped, and `no-new-privileges`.

## Why this replaces the Debian image

| | avpnusr/torprivoxy:latest-debian | torproxy:arti |
|---|---|---|
| Tor implementation | C tor 0.4.9.11 (Debian) | Arti 2.8.0 (Rust, memory-safe) |
| HTTP proxy | Privoxy 4.0.0 on 8118 | none (SOCKS5 only) |
| Bridges / PTs | obfs4proxy 0.0.14 (unmaintained) | `bridges` variant only: lyrebird (obfs4, webtunnel, meek_lite, snowflake) |
| Base | Debian 13, 131 deb packages | Chainguard glibc-dynamic, 8 apk packages (adds Wolfi `sqlite-libs`) |
| Process model | tini + runit + shell entrypoint | Arti is PID 1 |
| Trivy (2026-11-20; default variant 2026-12-06) | 292 CVEs (13 critical, 155 high) | 1 medium (`rsa`, not affected: VEX attached, see [VEX](#vex)) |
| Grype (2026-11-20; default variant 2026-12-06) | 293 CVEs (51 critical, 248 high) | 1 medium (same) |
| SBOM components (default variant) | — | 417 (was 486 with lyrebird and vendored C libraries) |
| Compressed / unpacked size | 62.2 MB / 263 MB | default variant: 52.9 MB unpacked (was 81.2 MB) |
| Works as published | No (see below) | Yes |

The published `latest-debian` image does not currently work. The `tordocker` user's home directory is `/nonexistent` and the torrc sets no `DataDirectory`, so tor fails config validation and runit restarts it every second. Its `BRIDGE` handling is also broken: `torrc.base` has no trailing newline, which merges lines into `BridgeRelay 0UseBridges 1`, and a `printf '%sn'` typo drops every bridge after the first.

Privoxy is gone. In the old image it loaded no action or filter files, so all it did was convert HTTP proxy requests to SOCKS. Clients that need an HTTP proxy are not supported by this image.

## Run

CI publishes signed images to `ghcr.io/<owner>/<repo>` (see [CI](#ci)) in two variants:

| Variant | Tags | Contents |
|---|---|---|
| default | `latest`, `arti-<version>`, `<YYYY-MM-DD>`, `sha-<commit>` | Arti only: SOCKS5 proxy, onion-service client, vanguards |
| bridges | `bridges`, `bridges-arti-<version>`, `bridges-<YYYY-MM-DD>`, `sha-<commit>-bridges` | adds Arti's bridge and pluggable-transport support, and lyrebird |

The floating tags `latest` and `bridges` move only after a person approves the run's `release` job (see [Setting up the repository](#setting-up-the-repository)). The versioned tags are published as soon as the image is signed and verified.

Use the default variant unless Tor is blocked where the proxy runs. The bridges variant adds about 66 Go modules (lyrebird's dependency tree includes the AWS SDK and the pion WebRTC/DTLS stack), and before the split every High or Critical finding the gate hit came from that tree.

Verify, then run:

```sh
scripts/verify-image.sh ghcr.io/<owner>/<repo>:latest
docker run -d --name torproxy --restart unless-stopped \
  --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 128 \
  --memory 512m --memory-swap 512m --cpus 2 --oom-score-adj 500 \
  -v arti-data:/var/lib/arti -p 127.0.0.1:9050:9050 ghcr.io/<owner>/<repo>:latest
```

To build and run locally instead: `docker compose up -d` (uses `compose.yaml`). For a Portainer stack, paste `deploy/portainer-stack.yml` into the web editor and replace the digest.

Point clients at `socks5h://127.0.0.1:9050`. Use the `socks5h` form (hostname sent to the proxy) so DNS resolution happens inside Tor. This image has no DNS port. A client that resolves names itself and hands the proxy an IP address leaks those lookups outside Tor, to your resolver and its upstream. Give each engagement or tool its own SOCKS username (`socks5h://eng-acme:x@HOST:9050`): Arti keeps streams with different credentials on different circuits, but all tools on one machine otherwise share them. [`docs/clients.md`](docs/clients.md) has per-client settings, and `scripts/dns-leak-canary.sh` checks any client for DNS leaks against Pi-hole.

To keep a Portainer stack on the newest verified image, install the daily verify-and-update timer in [`deploy/pi-updater/`](deploy/pi-updater/). It verifies signatures and attestations before redeploying, and rolls back if the new container doesn't become healthy.

Publish 9050 on explicit IPv4 addresses only (`127.0.0.1:9050:9050`, plus the host's LAN address if needed), never as a bare port: that also listens on every IPv6 address. Arti logs a warning that it listens on a non-local address. That is expected inside a container, but anything that can reach the published port can use your Tor client. Arti has no client allow-list, and Docker's published ports bypass ufw, so before you open the port to LAN clients, install the `DOCKER-USER` allow-list in [`deploy/lan-firewall/`](deploy/lan-firewall/).

The memory and CPU limits keep a busy or flooded proxy from starving other services on the host. `arti.toml` caps Arti's tracked memory at 256 MiB (the default, "auto", sized itself to about 5.9 GiB on an 8 GB Raspberry Pi), and the container limit leaves room for memory Arti doesn't track. `--oom-score-adj 500` makes the kernel kill this container before anything else if the host still runs out.

The `/var/lib/arti` volume holds guard state and the directory cache. Keep it across restarts. A named volume gets the right ownership automatically. A bind mount must be owned by 65532:65532 with mode 0700.

### Bridges

Bridges need the `bridges` image (`ghcr.io/<owner>/<repo>:bridges`, or build with `--build-arg WITH_BRIDGES=1`); the default image has no bridge support and no lyrebird. Mount a TOML file into `/etc/arti/arti.d/`:

```toml
[bridges]
enabled = true
bridges = [
  "obfs4 192.0.2.10:443 FINGERPRINT cert=... iat-mode=0",
]

[[bridges.transports]]
protocols = ["obfs4", "webtunnel"]
path = "/usr/bin/lyrebird"
run_on_startup = false
```

```sh
sudo chown root:root bridges.toml && sudo chmod 0644 bridges.toml
-v ./bridges.toml:/etc/arti/arti.d/bridges.toml:ro
```

The file must be owned by root (or by UID 65532) and not writable by group or others. Arti refuses any other config file and exits with `Bad owner (UID …) on file or directory`, so a file you created as your normal user needs the `chown` above. Arti starts lyrebird when a bridge needs it and stops it on shutdown.

### Healthcheck

`/usr/bin/healthcheck` fetches `https://check.torproject.org/api/ip` through the local SOCKS5 port and requires `IsTor: true`. Override it with `HEALTHCHECK_URL` (any 2xx/3xx counts as healthy; `.onion` HTTPS skips certificate checks because the onion address authenticates the service) and `HEALTHCHECK_PROXY`.

### Stopping

The image sets `STOPSIGNAL SIGINT`. As PID 1, Arti ignores SIGTERM, so without this `docker stop` waits the full timeout and kills it (exit 137). With SIGINT it shuts down in under a second with exit 0.

## Migrating from the Debian image

- Port 8118 (Privoxy) is gone. Use SOCKS5 on 9050.
- The data path is `/var/lib/arti` and the UID is 65532 (the old image used `tordocker`, UID 102).
- The `BRIDGE` environment variable is replaced by a mounted `bridges.toml`, in the `bridges` image.
- There is no shell, so `docker exec ... sh` doesn't work. Debug with `docker logs`, or run a throwaway container with an overridden entrypoint such as `--entrypoint /usr/bin/arti torproxy:arti --version`.

## Build

```sh
docker buildx build -t torproxy:arti .                                    # default variant
docker buildx build --build-arg WITH_BRIDGES=1 -t torproxy:arti-bridges . # with bridges and lyrebird
```

To build from the same pinned, signature-verified base images as CI (needs cosign):

```sh
docker buildx build $(ci/resolve-bases.sh --build-args) -t torproxy:arti .
```

Behind a TLS-inspecting proxy, pass its CA as a BuildKit secret; it is used only in build stages and never reaches the final image:

```sh
docker buildx build --secret id=ca,src=/path/to/corp-ca.pem -t torproxy:arti .
```

The first build compiles Arti (about 9 minutes on 2 cores). Cargo's registry and target directories are BuildKit cache mounts, so later rebuilds and version bumps are incremental. Chainguard's free images publish amd64 and arm64. For arm64, build on an arm64 runner; compiling Arti under QEMU is very slow.

### Supply chain

- **Base images**: `ci/resolve-bases.sh` resolves each Chainguard `:latest` tag (taken from the Dockerfile's `ARG` defaults) to its index digest and verifies Chainguard's keyless signature on it (identity `https://github.com/chainguard-images/images/.github/workflows/release.yaml@refs/heads/main`). CI runs it once per run and builds every platform and variant from those digests, so a swapped or poisoned upstream tag can't flow into an image this repository signs. The runtime base digest is recorded in the image's `org.opencontainers.image.base.name` label.
- **Arti**: built from crates.io with `--locked`, so the release's `Cargo.lock` pins the whole dependency tree and cargo verifies crate checksums. It uses `rustls-ring` instead of OpenSSL. Not compiled in: HTTP CONNECT, the DNS proxy, `compression` and `static-sqlite`. `compression` adds xz and zstd, vendored C decompressors fed by directory caches (which are Tor relays); without it Arti uses deflate, which is pure Rust, at the cost of larger directory downloads. `static-sqlite` compiles a vendored SQLite into the binary, where scanners can't see it (it was 3.53.2, five patch releases behind); instead Arti links Wolfi's `sqlite-libs`, which is in the apk database and patched by Chainguard. `cargo auditable` embeds all crates (406 in the default variant) in the binary, so syft, trivy and grype can inventory and scan them.
- **SBOM policy**: `ci/check-sbom.sh` fails the build if any crate vendors xz or zstd, if SQLite isn't the `sqlite-libs` package, if the default variant contains lyrebird or its dependencies, or if the bridges variant lacks lyrebird.
- **lyrebird** (bridges variant only): fetched through the Go module proxy and verified against sum.golang.org. Version 0.10.0 pins dependencies that govulncheck reports as reachable (`golang.org/x/net`, `x/crypto`, `klauspost/compress`, `andybalholm/brotli`). The build bumps them with `LYREBIRD_DEP_BUMPS`, runs lyrebird's `go vet` and test suite, and then runs govulncheck.
- **Gate**: govulncheck runs on both Go binaries and fails the build on any reachable vulnerability. Override deliberately with `--build-arg GOVULNCHECK=0`.
- **Runtime libraries**: the build adds any shared libraries Arti needs to the base's apk database with `apk add --root`, so SBOM tools see them. Today that is `sqlite-libs`; glibc and libgcc come with the base.

### Keeping it current

```sh
scripts/bump-versions.sh           # current vs latest: Arti, lyrebird and every tool pin
scripts/bump-versions.sh --apply   # rewrite the Arti and lyrebird ARG pins, then rebuild and re-scan
```

`.github/workflows/bump.yml` runs this every Tuesday. When there is a newer Arti or lyrebird, it commits the new pins to a `bump/…` branch, opens a pull request, and starts the build workflow on that branch. Arti's security fixes are tracked as TROVE entries, which rarely get a CVE or GHSA ID, so the vulnerability gate can't tell that Arti is outdated; following releases is the only signal. Before merging a bump, read the [Arti changelog](https://gitlab.torproject.org/tpo/core/arti/-/blob/main/CHANGELOG.md) for TROVE entries and breaking changes. Opening the pull request needs **Settings > Actions > General > Workflow permissions > Allow GitHub Actions to create and approve pull requests**; without it, the job opens an issue with a link to create the pull request instead.

When you bump lyrebird, check whether its `go.mod` already includes the `LYREBIRD_DEP_BUMPS` versions, and remove entries that are no longer needed. The govulncheck gate fails the build if a needed bump is missing.

The Chainguard base images use the free `:latest` tags, which are rebuilt continuously. CI resolves and verifies them on every run (see Supply chain) and rebuilds weekly to pick up base fixes.

## CI

`.github/workflows/build.yml` runs on pull requests, on pushes to `main`, every Monday at 05:23 UTC, and on demand. The weekly run rebuilds from scratch (no cache), so the image picks up fixes in the Chainguard base and build images even when nothing in the repository changed.

| Job | Pull request | `main` (push, schedule, manual) |
|---|---|---|
| Lint | hadolint, shellcheck, healthcheck `go vet`/tests, actionlint, zizmor (pedantic) | same |
| Resolve and verify base images | resolve the four Chainguard bases to digests, verify Chainguard's signatures | same |
| Build (amd64 and arm64 × default and bridges, native runners) | build, scan, SBOM policy, gate; the image goes to the smoke job as an artifact, nothing is pushed | fresh build pushed **by digest only**, then pulled back, scanned and gated as pushed |
| Smoke (same matrix) | live Tor bootstrap with the image as built | live Tor bootstrap with the pushed digest |
| Publish (per variant) | — | index, sign, attest, verify, then move the versioned tags |
| Release (per variant, `release` environment) | — | after approval: verify again, then move `latest` / `bridges` |

The smoke test (`ci/smoke-test.sh`) runs the image read-only with no capabilities and the same memory, CPU and OOM settings as the stack, checks the memory quota, the user, stop signal, missing shell, version label, SOCKS5 handshake, clean stop, restart and the lyrebird launch for bridges. In CI (`REQUIRE_TOR=1`) it also waits for a real Tor bootstrap and requires `IsTor: true` both from the in-container healthcheck and from a host client over `socks5h`. The host client gets three tries, each with a new SOCKS username so Arti builds a fresh circuit: one bad exit is not an image defect, but a broken image fails every try.

The vulnerability gate (`ci/gate.sh`) fails on any HIGH or CRITICAL finding from Trivy or Grype that has a fix. Unfixed findings are reported but don't fail. To accept a finding, add it to `ci/allowlist.txt` with an expiry date and a reason; expired entries stop applying.

If the strict gate blocks, the job scans the image currently published as `latest` (same platform) and re-runs the gate in no-regression mode (`BASELINE=dir ci/gate.sh`): only findings the published image doesn't already have fail the build. A candidate that is no worse than what users run today ships, with a warning and the remaining findings listed in the summary. Without this, one finding in an optional component kept the older, more vulnerable image live and froze every base-image and Arti update behind it.

On `main` and scheduled runs, a failure opens (or comments on) an issue titled "Main build is failing: latest is not being updated", which notifies the repository's watchers. The next successful run closes it.

Publishing happens only if every platform passed. `ci/publish.sh` then:

1. Creates the multi-platform index with only a `sha-<commit>` tag, and checks that it references exactly the digests that were tested and scanned.
2. Signs the index and each platform image with keyless cosign (the GitHub OIDC identity of this workflow on `main`).
3. Attests each platform's SPDX SBOM (Syft), vulnerability report (Trivy, cosign-vuln format) and OpenVEX statements (`ci/vex.sh`), and adds GitHub build provenance for the index.
4. Runs `scripts/verify-image.sh` against the digest. Only if every signature and attestation verifies does it move `arti-<version>` and `<YYYY-MM-DD>`, and it then checks that each tag resolves to the signed digest.
5. The `release` job, in the `release` environment, waits for approval, verifies the digest again, and only then moves `latest` (or `bridges`). A push to `main` alone therefore can't change what deployments and the Pi updater pull.

Where the results go:

- **Images and attestations:** GHCR. Signatures, SBOMs and vulnerability reports are attached to each image as OCI referrers, or as `sha256-…` tags on registries without the referrers API.
- **Code scanning:** Trivy and Grype SARIF per platform, in the Security tab.
- **Workflow artifacts** (90 days): `scan-<arch>` holds all scan outputs, both SBOM formats (SPDX and CycloneDX) and the gate summary. `verified-attestations` holds the SBOMs and reports as extracted from the signed attestations.
- **Run summary:** per-platform scan counts, digests and tags, plus a drift report from `scripts/bump-versions.sh` for Arti, lyrebird and every pinned tool.

### VEX

`vex/statements.json` records findings that scanners report but that don't affect this image, each with a justification. Today that's one: CVE-2023-49092 (GHSA-c38w-74pg-36hr, the Marvin timing attack in the `rsa` crate). The attack recovers a private key by timing private-key operations. Arti runs here only as a client: it uses RSA to verify relay and directory-authority signatures and holds no RSA private key.

At publish time, `ci/vex.sh` turns the statements into an OpenVEX document whose products are the platform and index digests (`pkg:oci/torproxy-hardened@sha256:…?repository_url=ghcr.io/…`). It is attested on each platform image with `--type openvex`. `scripts/verify-image.sh` checks the attestation and, given a directory, writes `vex-<arch>.openvex.json`. Scanners then apply it:

```sh
scripts/verify-image.sh ghcr.io/<owner>/<repo>:latest ./attestations
grype ghcr.io/<owner>/<repo>@sha256:… --vex attestations/vex-amd64.openvex.json
trivy image --vex attestations/vex-amd64.openvex.json ghcr.io/<owner>/<repo>@sha256:…
```

Both scanners were tested to suppress the `rsa` finding this way, by platform digest and by index digest. A statement names an exact package version, so it stops applying when that package changes, and the new version gets a fresh review. A VEX that doesn't verify against this repository's workflow identity is never used.

### Reproducibility

Main-branch builds set `SOURCE_DATE_EPOCH` to the commit time and use BuildKit's `rewrite-timestamp`. That way, file times and the image creation time don't depend on when the build ran. A consequence: an image's "created" time is its commit's time, even for a weekly rebuild.

`.github/workflows/repro.yml` (monthly, or on demand) checks the result:

1. It builds the default amd64 image twice, on two runners, with no cache and the same verified base digests.
2. `ci/repro-fingerprint.sh` fingerprints both builds: the manifest, the config, each layer, and the sha256 of `/usr/bin/arti` and `/usr/bin/healthcheck`.
3. It compares them. The workflow fails if either binary differs. The whole image can still differ if Wolfi publishes a new `sqlite-libs` between the two builds.

### Verifying an image

```sh
scripts/verify-image.sh ghcr.io/<owner>/<repo>:latest ./attestations
```

This checks the keyless signature on the index and each platform, the SBOM, vulnerability and VEX attestations (a missing VEX is a warning: images published before 2026-12-07 have none), and the GitHub build provenance (needs `gh`, logged in). It accepts only signatures from `build.yml` on `refs/heads/main` of the repository in the image path, and rejects provenance from self-hosted runners. With a directory argument, it writes each platform's verified SBOM, vulnerability report and VEX there. It needs docker (buildx), cosign 3.x and jq.

### Setting up the repository

- **Release approvals**: in **Settings > Environments**, open (or create) `release`, add yourself under **Required reviewers**, and limit **Deployment branches** to `main`. Until a reviewer is set, the release job runs without waiting. GitHub notifies reviewers when a run is waiting; approve it from the run page.
- **Branch ruleset on `main`**: `.github/rulesets/main.json` requires a pull request and the ten CI checks (from GitHub Actions only), and blocks force pushes and deletion. Admins may bypass only through a pull request, so nothing, including a token acting as you, can push straight to `main`. Load it with **Settings > Rules > Rulesets > New ruleset > Import a ruleset**, or `gh api -X POST repos/<owner>/<repo>/rulesets --input .github/rulesets/main.json`. Without a second reviewer, the ruleset can't stop someone holding your own credentials; the release approval is the human check that remains.
- Actions only needs the default read-only `GITHUB_TOKEN`; each job requests what it uses. The workflow sets `permissions: {}` and pins every action to a commit SHA, and Dependabot (`.github/dependabot.yml`) keeps those pins current with a 7-day cooldown.
- The first publish creates a private GHCR package. Make it public in the package settings if you want anonymous pulls. It links to the repository through the `org.opencontainers.image.source` label.
- `ubuntu-24.04-arm` runners are free on public repositories. On private repositories they have 2 vCPUs and use the plan's included Actions minutes.
- Code scanning needs a public repository or GitHub Advanced Security. Without it the SARIF upload is skipped, and the SARIF is still in the artifact.
- Require the `Lint`, `Resolve and verify base images`, `Build …` and `Smoke …` checks (four of each: amd64, arm64, and their `(bridges)` variants) in branch protection for `main`.
- GitHub disables scheduled workflows after 60 days without repository activity. Re-enable the workflow from the Actions tab if that happens.
- On `main`, each build pushes platform images by digest before testing them. A run that fails the smoke test or gate leaves those untagged, unsigned digests in GHCR. Nothing references them; a GHCR retention policy or cleanup action can remove untagged versions.
- Harden-Runner runs in `block` mode for every job except the smoke test: each job lists the endpoints it may reach in `allowed-endpoints`, and any other connection fails. The smoke test stays in `audit` mode because a live Tor bootstrap connects to relays on arbitrary addresses and ports; that's why it is a separate job with only read permissions. If a job fails on a blocked endpoint, the Harden-Runner summary names it.

### Running the CI steps locally

```sh
docker buildx build -t torproxy:arti .
ci/smoke-test.sh torproxy:arti               # add REQUIRE_TOR=1 if this host can reach Tor
ci/scan.sh torproxy:arti scan && ci/gate.sh scan
```

The scanners run as digest-pinned containers, so local results match CI.

## Caveats

- The Tor Project calls Arti fast-moving. Its CLI is not covered by semver, and it has no control port, so tools that speak Tor's control protocol (nyx, stem) won't work.
- Live Tor bootstrap was not verified where this image was first built, because outbound connections to Tor relays were blocked there. The CI smoke test covers it on every run (`REQUIRE_TOR=1`).
