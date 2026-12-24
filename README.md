# torproxy-hardened

A Tor SOCKS5 proxy container built on [Arti](https://gitlab.torproject.org/tpo/core/arti), the Tor Project's Rust implementation of Tor, running as a single process on Chainguard's `glibc-dynamic` base. It replaces `avpnusr/torprivoxy:latest-debian` for clients that use SOCKS5 only.

The image has no shell and no package manager, and runs as UID 65532. It works with a read-only root filesystem, all capabilities dropped, and `no-new-privileges`.

## Why this replaces the Debian image

| | avpnusr/torprivoxy:latest-debian | torproxy:arti |
|---|---|---|
| Tor implementation | C tor 0.4.9.11 (Debian) | Arti (Rust, memory-safe); the pinned version is `ARTI_VERSION` in the Dockerfile |
| HTTP proxy | Privoxy 4.0.0 on 8118 | none (SOCKS5 only) |
| Bridges / PTs | obfs4proxy 0.0.14 (unmaintained) | `bridges` variant only: lyrebird (obfs4, webtunnel, meek_lite, snowflake) |
| Base | Debian 13, 131 deb packages | Chainguard glibc-dynamic, 8 apk packages (adds Wolfi `sqlite-libs`) |
| Process model | tini + runit + shell entrypoint | Arti is PID 1 |
| Trivy (2026-11-20; default variant 2026-12-24) | 292 CVEs (13 critical, 155 high) | 1 medium (`rsa`, not affected: VEX attached, see [VEX](#vex)) |
| Grype (2026-11-20; default variant 2026-12-24) | 293 CVEs (51 critical, 248 high) | 2 medium (the same, and one in `sqlite-libs` without a fix) |
| SBOM components (default variant) | — | 389 |
| Compressed / unpacked size (amd64) | 62.2 MB / 263 MB | default variant: 15.5 MB / 36.6 MB |
| Works as published | No (see below) | Yes |

The published `latest-debian` image does not currently work. The `tordocker` user's home directory is `/nonexistent` and the torrc sets no `DataDirectory`, so tor fails config validation and runit restarts it every second. Its `BRIDGE` handling is also broken: `torrc.base` has no trailing newline, which merges lines into `BridgeRelay 0UseBridges 1`, and a `printf '%sn'` typo drops every bridge after the first.

Privoxy is gone. In the old image it loaded no action or filter files, so all it did was convert HTTP proxy requests to SOCKS. Clients that need an HTTP proxy are not supported by this image.

## Run

CI publishes signed images to `ghcr.io/<owner>/<repo>` (see [CI](#ci)) in two variants:

| Variant | Tags | Contents |
|---|---|---|
| default | `latest`, `arti-<version>`, `<YYYY-MM-DD>`, `sha-<commit>` | Arti only: SOCKS5 proxy, onion-service client, vanguards |
| bridges | `bridges`, `bridges-arti-<version>`, `bridges-<YYYY-MM-DD>`, `sha-<commit>-bridges` | adds Arti's bridge and pluggable-transport support, and lyrebird |

The floating tags `latest` and `bridges` are moved by the run's `release` job, which waits for a person's approval once the `release` environment has a required reviewer (see [Setting up the repository](#setting-up-the-repository); **until that is configured they move automatically**). The versioned tags are published as soon as the image is signed and verified. `sha-<commit>` is a build-candidate tag, pushed before signing: don't deploy from it without verifying.

Use the default variant unless Tor is blocked where the proxy runs. The bridges variant adds about 66 Go modules (lyrebird's dependency tree includes the AWS SDK and the pion WebRTC/DTLS stack), and before the split every High or Critical finding the gate hit came from that tree.

Verify, then run:

```sh
scripts/verify-image.sh ghcr.io/<owner>/<repo>:latest      # prints "image: …@sha256:…" and checks it
docker run -d --name torproxy --restart unless-stopped \
  --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 128 \
  --memory 512m --memory-swap 512m --cpus 2 --oom-score-adj 500 \
  -v arti-data:/var/lib/arti -p 127.0.0.1:9050:9050 ghcr.io/<owner>/<repo>@sha256:<the digest it verified>
```

Run the digest that was verified, not the tag: a tag can move between the check and the pull. Verification proves the image was built by this repository's workflow on `main`; it does not prove the image is the newest one (every image ever published still verifies), which is why the host-side updater below also refuses anything older than what it runs.

To build and run locally instead: `docker compose up -d` (uses `compose.yaml`). For a deployment managed as a compose stack (plain Docker Compose, Arcane, Portainer), start from [`deploy/stack.yml`](deploy/stack.yml).

Point clients at `socks5h://127.0.0.1:9050`. Use the `socks5h` form (hostname sent to the proxy) so DNS resolution happens inside Tor. This image has no DNS port. A client that resolves names itself and hands the proxy an IP address leaks those lookups outside Tor, to your resolver and its upstream. Give each engagement or tool its own SOCKS username (`socks5h://eng-acme:x@HOST:9050`): Arti keeps streams with different credentials on different circuits, but all tools on one machine otherwise share them. [`docs/clients.md`](docs/clients.md) has per-client settings, and `scripts/dns-leak-canary.sh` checks a client for DNS leaks that go through Pi-hole (it can't see DNS-over-HTTPS or a hard-coded resolver).

To keep a deployment on the newest verified image, install the daily verify-and-update timer in [`deploy/pi-updater/`](deploy/pi-updater/): `sudo bash deploy/pi-updater/install.sh` from a clone sets it up, and the proxy too if none runs yet. It works on a compose file on disk (plain Docker Compose, Arcane) or through the Portainer API. It verifies signatures, attestations and provenance before redeploying, refuses an image older than the one it runs (a moved-back tag) or of the wrong variant, and rolls back if the new container doesn't become healthy.

Publish 9050 on explicit IPv4 addresses only (`127.0.0.1:9050:9050`, plus the host's LAN address if needed), never as a bare port: that also listens on every IPv6 address. Arti logs a warning that it listens on a non-local address. That is expected inside a container, but anything that can reach the published port can use your Tor client. Arti has no client allow-list, and Docker's published ports bypass ufw, so before you open the port to LAN clients, install the allow-list in [`deploy/lan-firewall/`](deploy/lan-firewall/), or better, leave the port on loopback and reach it over an SSH tunnel ([`docs/clients.md`](docs/clients.md)): the SOCKS leg across the LAN is neither encrypted nor authenticated.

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
```

and add `-v ./bridges.toml:/etc/arti/arti.d/bridges.toml:ro` to the `docker run` command (in a stack, see the commented lines in `deploy/stack.yml`).

The file must be owned by root (or by UID 65532) and not writable by group or others. Arti refuses any other config file and exits with `Bad owner (UID …) on file or directory`, so a file you created as your normal user needs the `chown` above. Arti starts lyrebird when a bridge needs it and stops it on shutdown.

### Healthcheck

`/usr/bin/healthcheck` fetches `https://check.torproject.org/api/ip` through the local SOCKS5 port and requires `IsTor: true`. Override it with `HEALTHCHECK_URL` (any 2xx/3xx answer counts as healthy, and a redirect is not followed; `.onion` HTTPS skips certificate checks because the onion address authenticates the service) and `HEALTHCHECK_PROXY`. Docker runs it every 15 seconds while the container starts (until the first success, for up to ten minutes) and every 15 minutes afterwards; three misses in a row mark the container unhealthy. Docker Engine older than 25 ignores the fast start-up interval, so there the container shows `starting` for the first 15 minutes; `docker exec torproxy /usr/bin/healthcheck` gives an answer at any time. Its output never includes the exit address. The check depends on check.torproject.org being reachable through Tor: an outage there can mark a working proxy unhealthy.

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
- **Arti**: built from crates.io with `--locked`, so the release's `Cargo.lock` pins the whole dependency tree and cargo verifies crate checksums. It uses `rustls-ring` instead of OpenSSL. Not compiled in: HTTP CONNECT, the DNS proxy, `compression` and `static-sqlite`. `compression` adds xz and zstd, vendored C decompressors fed by directory caches (which are Tor relays); without it Arti uses deflate, which is pure Rust, at the cost of larger directory downloads. `static-sqlite` compiles a vendored SQLite into the binary, where scanners can't see it (it was 3.53.2, five patch releases behind); instead Arti links Wolfi's `sqlite-libs`, which is in the apk database and patched by Chainguard. `cargo auditable`, which comes with the Rust image, embeds the list of crates in the binary (378 in the default variant), so syft, trivy and grype can inventory and scan them.
- **SBOM policy**: `ci/check-sbom.sh` fails the build if Arti's crates are not in the SBOM (the scanners would then find nothing in them), if any crate vendors xz or zstd, if SQLite isn't the `sqlite-libs` package, if the default variant contains lyrebird or its dependencies, or if the bridges variant lacks lyrebird. It is a check for those specific libraries, not for all native code: `ring`, Arti's crypto backend, ships its own C and assembly.
- **lyrebird** (bridges variant only): fetched through the Go module proxy and verified against sum.golang.org. Lyrebird's own `go.mod` sometimes pins dependencies at versions with known vulnerabilities, so the build can raise them with `LYREBIRD_DEP_BUMPS` (the Dockerfile comment says which and why; none are needed at present), runs lyrebird's `go vet` and test suite against the result, and then runs govulncheck.
- **govulncheck**: runs on both Go binaries inside the build and fails it on any reachable vulnerability. This gate has no waiver list and no no-regression mode; the fix is a dependency bump, which the weekly bump workflow proposes (below). Override deliberately with `--build-arg GOVULNCHECK=0`.
- **Runtime libraries**: the build adds any shared libraries Arti needs to the base's apk database with `apk add --root`, so SBOM tools see them. Today that is `sqlite-libs`; glibc and libgcc come with the base.

### Keeping it current

```sh
scripts/bump-versions.sh                        # current vs latest: Arti, lyrebird, dependency bumps, tool pins
scripts/bump-versions.sh --apply                # rewrite the Arti, lyrebird and LYREBIRD_DEP_BUMPS pins
DISCOVER=1 scripts/bump-versions.sh --apply     # also add bumps for modules govulncheck flags (needs docker)
```

`.github/workflows/bump.yml` runs this every Tuesday with `DISCOVER=1`. When there is a newer Arti or lyrebird, or a lyrebird dependency that govulncheck reports a reachable, fixed vulnerability in, it commits the new pins to a `bump/…` branch, opens a pull request, and starts the build workflow on that branch. It also keeps an issue open while any tool pin (scanners, linters, BuildKit) is behind, and opens one if the check itself fails. Arti's security fixes are tracked as TROVE entries, which rarely get a CVE or GHSA ID, so the vulnerability gate can't tell that Arti is outdated; following releases is the only signal. Before merging a bump, read the [Arti changelog](https://gitlab.torproject.org/tpo/core/arti/-/blob/main/CHANGELOG.md) for TROVE entries and breaking changes. Opening the pull request needs **Settings > Actions > General > Workflow permissions > Allow GitHub Actions to create and approve pull requests**; without it, the job opens an issue with a link to create the pull request instead.

Everything the script fetches (version numbers, a tag name, a commit) must match a strict pattern before it is written to the Dockerfile or used in a branch name.

When you bump lyrebird, check whether its `go.mod` already includes the `LYREBIRD_DEP_BUMPS` versions, and remove entries that are no longer needed. The govulncheck gate fails the build if a needed bump is missing.

The Chainguard base images use the free `:latest` tags, which are rebuilt continuously. CI resolves and verifies them on every run (see Supply chain) and rebuilds weekly to pick up base fixes.

## CI

`.github/workflows/build.yml` runs on pull requests, on pushes to `main`, every Monday at 05:23 UTC, and on demand. The weekly run rebuilds from scratch (no cache), so the image picks up fixes in the Chainguard base and build images even when nothing in the repository changed.

| Job | Pull request | `main` (push, schedule, manual) |
|---|---|---|
| Resolve and verify base images | resolve the four Chainguard bases to digests; verify Chainguard's signature, that it names the right repository, and that the image is recent | same |
| Lint | hadolint, shellcheck, the script tests (`ci/test-*.sh`), healthcheck `gofmt`/`go vet`/tests with the verified Go image, actionlint, zizmor (pedantic) | same |
| Build (amd64 and arm64 × default and bridges, native runners) | build, scan, SBOM policy, gate; the image leaves the job as an artifact. **No registry credentials and no write permission on any event.** | same, from a fresh no-cache build |
| Upload scan results | Trivy and Grype SARIF to code scanning (reporting only) | same |
| Push (main only) / Push rehearsal (pull requests) | the scripts of the next steps push both platforms of the default image to a throwaway registry inside the job, then index, sign (with a throwaway key), attest, verify and tag them | checks the archive has the scanned image's layers, then pushes it **by digest only** (skopeo) |
| Smoke (same matrix as Build) | live Tor bootstrap with the image as built | live Tor bootstrap with the pushed digest |
| Publish (per variant) | — | index, sign, attest, verify, then move the versioned tags |
| Release (`release` environment) | — | after approval: verify again, skip if the tag already points at a newer image, then move `latest` / `bridges` |

The linters and script tests run beside the builds, and the scanners and their databases are fetched while the image builds. Nothing is pushed unless Lint passed. Built images are kept for one day, so to repeat a failed Lint on `main` later than that, re-run all jobs.

The two variants ship independently: push, smoke, publish and release each check their own variant's jobs (`ci/require-jobs.sh`). A failure in the bridges variant, whose dependency tree is much larger, doesn't hold back `latest`. Only the push, publish and release jobs can write packages, and none of them runs on pull requests.

The smoke test (`ci/smoke-test.sh`) runs the image read-only with no capabilities and the same memory, CPU and OOM settings as the stack, checks the memory quota, the user, stop signal, that there is no shell, busybox or apk, version label, SOCKS5 handshake, clean stop, restart and the lyrebird launch for bridges. In CI (`REQUIRE_TOR=1`) it also waits for a real Tor bootstrap and requires `IsTor: true` both from the in-container healthcheck and from a host client over `socks5h`. The host client gets three tries, each with a new SOCKS username so Arti builds a fresh circuit: one bad exit is not an image defect, but a broken image fails every try.

The vulnerability gate (`ci/gate.sh`) fails on any HIGH or CRITICAL finding from Trivy or Grype that has a fix, and on a scan report that is missing, cut short or not what the scanner writes. Unfixed findings are reported but don't fail. To accept a finding, add it to `ci/allowlist.txt` with an expiry date and a reason; expired entries stop applying. A waiver written with either scanner's ID covers the other scanner's row for the same vulnerability. Findings that have a fix but no severity yet (new advisories, most Go vulnerability IDs) are listed in the summary and raise a warning; they don't fail the gate, and a rebuild or a dependency bump clears them.

If the strict gate blocks, the job scans the image currently published under the variant's floating tag (same platform) and re-runs the gate in no-regression mode (`BASELINE=dir ci/gate.sh`): only findings the published image doesn't already have fail the build. A candidate that is no worse than what users run today ships, and an issue ("Fixable HIGH/CRITICAL findings are being shipped") stays open until a run passes the strict gate. Two limits: the build-time govulncheck gate has no such mode, and the baseline is whatever the floating tag points at.

On `main` and scheduled runs, each variant that isn't published opens (or comments on) an issue titled "Main build is failing: latest is not being updated" (or `bridges`), assigned to and mentioning the repository owner. The next run that publishes that variant closes it. A failed, rejected or expired release, repository protections that are switched off, and a rollback switch that was left on get their own issues the same way.

A variant is published only if all of its own builds, pushes and smoke tests passed. `ci/publish.sh` then:

1. Creates the multi-platform index with only a `sha-<commit>` tag, and checks that it has exactly one image for amd64 and one for arm64: the digests that were tested and scanned.
2. Signs the index and each platform image with keyless cosign (the GitHub OIDC identity of this workflow on `main`).
3. Attests each platform's SPDX SBOM (Syft), vulnerability report (Trivy, cosign-vuln format) and OpenVEX statements (`ci/vex.sh`), and adds GitHub build provenance for the index.
4. Runs `scripts/verify-image.sh` against the digest. Only if every signature and attestation verifies (a missing VEX is just a warning) does it move `arti-<version>` and `<YYYY-MM-DD>`, and it then checks that each tag resolves to the signed digest.
5. The `release` job, in the `release` environment, waits for approval (once a required reviewer is configured), verifies the digest again, and only then moves `latest` and `bridges`. Releases run one at a time.

Steps 4 and 5 don't move a tag back. Each index records its commit, and a tag that points at a build of a later commit, or at a later build of the same commit, stays where it is. So approving an old run late, running its release again or building an old commit again leaves the tag alone, and the release reports "superseded". If the two images can't be put in order (the current image's commit is not in the history of `main`), the job fails instead of guessing. So does the release when the image that would stay under `latest` can't be verified, because its attestations were deleted, say. A versioned tag in that state stays where it is, with a warning. Where a tag points is what the registry says: a wrong "not found" for the tag, or an outdated answer that names an older image, can't be told from a true one. The `sha-<commit>` tag is only a candidate: it points at whatever run of that commit published last.

Two kinds of old runs get through. For builds of the same commit, "later" means scanned later, so running the builds of an old run again makes an image that counts as the newest, on the base images that run had found. And a re-run uses the scripts of its own commit. Those of `ab4915b` (23 December 2026) and older compare scan times at most, and only for `latest` and `bridges`; those of `8ae7dc9` (6 December 2026) and older move these two tags without an approval. GitHub offers a re-run for 30 days.

To go back on purpose, revert the change on `main`: the revert is a later commit. To put an earlier image itself back, set the repository variable `ALLOW_ROLLBACK` to `1` (**Settings > Secrets and variables > Actions > Variables**), re-run the release job of the run that built it, and delete the variable. That puts `latest` and `bridges` back together. While it is set, every run warns, and the issue about repository protections is open. For one of the two tags only, or for a run that is more than 30 days old, or of `ab4915b` or older (which don't know the variable), move the tag by hand instead, logged in to `ghcr.io` with a token that may write packages: `docker buildx imagetools create --tag ghcr.io/benheise/torproxy-hardened:latest ghcr.io/benheise/torproxy-hardened@sha256:<digest>`.

Where the results go:

- **Images and attestations:** GHCR. Signatures, SBOMs and vulnerability reports are attached to each image as OCI referrers, or as `sha256-…` tags on registries without the referrers API.
- **Code scanning:** Trivy and Grype SARIF per platform, in the Security tab.
- **Workflow artifacts** (90 days): `scan-<variant>-<arch>` holds all scan outputs, both SBOM formats (SPDX and CycloneDX) and the gate summary. `verified-attestations-<variant>` holds the SBOMs and reports as extracted from the signed attestations.
- **Run summary:** per-platform scan counts, digests and tags. Version and tool-pin drift is reported by the weekly bump workflow.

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

Main-branch builds set `SOURCE_DATE_EPOCH` to the commit time and use BuildKit's `rewrite-timestamp`. That way, file times and the image creation time don't depend on when the build ran. A consequence: an image's "created" time is its commit's time, even for a weekly rebuild. The files the build adds all carry one fixed date, so a layer whose content did not change is the same layer as in the last release. A host whose Docker uses the containerd image store (the default for new installations since Docker 29) doesn't download it again; with the older storage drivers, it does whenever the base image changed.

`.github/workflows/repro.yml` (twice a month, or on demand) checks the published image, not just the build:

1. For each platform of the image tagged `latest`, it reads the inputs the build recorded in the image's labels: the commit, the four base-image digests and the creation time.
2. It checks out that commit and rebuilds with exactly those inputs on a fresh runner (amd64 and arm64).
3. It compares the rebuild with the published image. The workflow fails unless `/usr/bin/arti` and `/usr/bin/healthcheck` are bit-for-bit identical, and reports whether the whole manifest is. The manifest can differ if Wolfi has published a new `sqlite-libs` since. Images published before the base digests were recorded (before 2026-12-16) can't be rebuilt exactly and are skipped.

### Verifying an image

```sh
scripts/verify-image.sh ghcr.io/<owner>/<repo>:latest ./attestations
```

This checks the index against its digest, the keyless signature on it and on each platform image, the SBOM, vulnerability and VEX attestations (a missing VEX is a warning: images published before 2026-12-07 have none), and the GitHub build provenance (repository, ref, GitHub-hosted runner), all with cosign: `gh` is not needed. It accepts only signatures from `build.yml` on `refs/heads/main` of the repository in the image path, and rejects provenance from self-hosted runners. With a directory argument, it writes each platform's verified SBOM, vulnerability report and VEX there. It needs docker (buildx), cosign 3.x and jq.

### Setting up the repository

- **Release approvals** (not on by default): in **Settings > Environments**, open `release`, add yourself under **Required reviewers**, and limit **Deployment branches** to `main`. Until a reviewer is set, the release job runs without waiting and a push to `main` is built, signed and released with no human step. GitHub notifies reviewers when a run is waiting; approve it from the run page.
- **Branch ruleset on `main`** (not on by default): `.github/rulesets/main.json` requires a pull request and the CI checks (from GitHub Actions only), and blocks force pushes and deletion. Load it with **Settings > Rules > Rulesets > New ruleset > Import a ruleset**, or `gh api -X POST repos/<owner>/<repo>/rulesets --input .github/rulesets/main.json`.
- **What those two do and don't give you**: the build workflow keeps an issue ("Repository protections are not switched on") open while either is missing or `ALLOW_ROLLBACK` is set. Even with both on, they don't stop someone holding your own credentials: an admin token can merge its own pull request and approve its own release. If automation or AI agents act in this repository, give them a separate identity (a fine-grained token or GitHub App with contents and pull-request access only), so that the approval is a check by a person.
- Actions only needs the default read-only `GITHUB_TOKEN`; each job requests what it uses. The workflow sets `permissions: {}` and pins every action to a commit SHA, and Dependabot (`.github/dependabot.yml`) keeps those pins current with a 7-day cooldown.
- The first publish creates a private GHCR package. Make it public in the package settings if you want anonymous pulls. It links to the repository through the `org.opencontainers.image.source` label.
- `ubuntu-24.04-arm` runners are free on public repositories. On private repositories they have 2 vCPUs and use the plan's included Actions minutes.
- Code scanning needs a public repository or GitHub Advanced Security. Without it the SARIF upload is skipped, and the SARIF is still in the artifact.
- The ruleset requires `Resolve and verify base images`, `Lint`, `Push rehearsal`, and the four `Build …` and four `Smoke …` checks (amd64, arm64, and their `(bridges)` variants).
- GitHub disables scheduled workflows after 60 days without repository activity. Re-enable the workflow from the Actions tab if that happens.
- On `main`, platform images are pushed by digest before the smoke test. A run that fails the smoke test leaves those untagged, unsigned digests in GHCR. Nothing references them; a GHCR retention policy or cleanup can remove them.
- Harden-Runner runs in `block` mode for every job in every workflow except the smoke test: each job lists the endpoints it may reach in `allowed-endpoints`, and any other connection fails. This limits where a compromised step can connect; it doesn't stop one from writing to a multi-tenant service on the list (GitHub, a registry, a storage bucket), which is why the jobs holding write tokens are kept small. The smoke test stays in `audit` mode because a live Tor bootstrap connects to relays on arbitrary addresses and ports; it has read-only permissions. If a job fails on a blocked endpoint, the Harden-Runner summary names it. A new version of an action can need a new endpoint; its Dependabot pull request then fails until the list is updated.

### Running the CI steps locally

```sh
docker buildx build -t torproxy:arti .
ci/smoke-test.sh torproxy:arti               # add REQUIRE_TOR=1 if this host can reach Tor
ci/scan.sh torproxy:arti scan && ci/gate.sh scan

# the scripts' own tests, with stand-ins for Docker, the registry, GitHub and Pi-hole
ci/test-ci.sh && ci/test-verify-image.sh && ci/test-updater.sh && ci/test-canary.sh
sudo ci/test-lan-firewall.sh       # real iptables, in network namespaces of its own
```

The scanners run as digest-pinned containers, so local results match CI. The installer's tests (`ci/test-installer.sh`) need a real Docker daemon and remove every container, network and volume in it, so run them against a throwaway one only.

## Caveats

- The Tor Project calls Arti fast-moving. Its CLI is not covered by semver, and it has no control port, so tools that speak Tor's control protocol (nyx, stem) won't work.
- Live Tor bootstrap was not verified where this image was first built, because outbound connections to Tor relays were blocked there. The CI smoke test covers it on every run (`REQUIRE_TOR=1`).
