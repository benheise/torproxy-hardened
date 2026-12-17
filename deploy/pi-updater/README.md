# Verified updates on the host

CI signs and attests every image, but nothing that deploys containers (Docker Compose, Arcane, Portainer) checks a signature, and the stack pins a digest that you copy by hand. Without something that verifies on the host, the signatures protect nothing at the point of deployment, and weekly rebuilds don't reach the box that runs the proxy.

`torproxy-update.sh` runs once a day from a systemd timer:

1. It resolves `ghcr.io/benheise/torproxy-hardened:latest` (or `:bridges`) to its index digest.
2. It reads the digest the deployment pins. If they match, it stops.
3. It runs `scripts/verify-image.sh` on the new digest. That checks the cosign signature, the SBOM and vulnerability attestations, and the GitHub build provenance, all made by this repository's `build.yml` on `main`. If anything fails, it stops and reports; the deployment is not touched.
4. It refuses a rollback and a variant swap:
   - A valid signature only proves the pipeline built an image at some point. Every image this repository has ever published still verifies, including ones with known vulnerabilities. So the new image's signed scan time must be later than the newest one this host has deployed (kept in `/var/lib/torproxy-updater`). A tag that was moved back is refused.
   - The image must be the variant the deployment follows (`default` for `latest`, `bridges` for `bridges`).
5. With `MODE=update`, it rewrites the digest, redeploys, and waits for the new container to pass its healthcheck (it runs the check itself every few seconds, so it doesn't depend on when Docker next runs it). If it doesn't within `HEALTH_TIMEOUT`, it redeploys the previous digest. With `MODE=notify`, it only reports that a verified update is available.

It also warns when the newest image deployed here is more than `STALE_DAYS` (21) old. The pipeline rebuilds weekly, so that means the pipeline has stopped publishing, or the registry keeps serving an old tag.

## What it trusts

The updater trusts whatever `build.yml` on `main` signs. Until the repository has a ruleset on `main` and a required reviewer on the `release` environment (see the main README), a push to `main` becomes a signed `latest` with no human step, and `MODE=update` installs it within a day. Use `MODE=notify` until both are switched on; the build workflow keeps an issue open while they are off.

## Backends

| `BACKEND` | Where the stack lives | How it deploys |
|---|---|---|
| `compose` (default) | A compose file on disk: plain Docker Compose, Arcane, Dockge. Default `/opt/stacks/torproxy/compose.yaml`, project `torproxy`. | Rewrites the digest in the file in place (owner and mode kept, previous version saved as `compose.yaml.previous`), then `docker compose up -d`. |
| `portainer` | Portainer's database | Portainer API (`PORTAINER_URL`, `PORTAINER_API_KEY`), keeping the stack's environment variables. |

The deployment must reference the image by digest exactly once (`ghcr.io/benheise/torproxy-hardened@sha256:…`), as `deploy/stack.yml` does. The script refuses to edit one with zero or several references.

A manager that keeps its own copy of the compose file (Arcane's project view, for example) sees the new digest the next time it reads the file. Don't let the manager auto-update the image as well: two updaters would fight, and only this one verifies.

## Install (Raspberry Pi OS / Debian / Ubuntu)

You need cosign 3.x, jq and curl. Docker's buildx and compose plugins ship with Docker 29. `gh` is not needed.

```sh
# cosign (arm64 shown; use cosign-linux-amd64 on x86), checked against the release's checksum file
v=v3.1.6
curl -fsSLO "https://github.com/sigstore/cosign/releases/download/$v/cosign-linux-arm64"
curl -fsSLO "https://github.com/sigstore/cosign/releases/download/$v/cosign_checksums.txt"
grep ' cosign-linux-arm64$' cosign_checksums.txt | sha256sum -c -
sudo install -m 0755 cosign-linux-arm64 /usr/local/bin/cosign
sudo apt-get install -y jq curl

# from a checkout of this repository
sudo install -d /usr/local/lib/torproxy
sudo install -m 0755 scripts/verify-image.sh /usr/local/lib/torproxy/
sudo install -m 0755 deploy/pi-updater/torproxy-update.sh /usr/local/sbin/
sudo install -m 0644 deploy/pi-updater/torproxy-update.service deploy/pi-updater/torproxy-update.timer /etc/systemd/system/
sudo install -m 0600 deploy/pi-updater/torproxy-updater.env.example /etc/torproxy-updater.env
sudoedit /etc/torproxy-updater.env      # BACKEND, COMPOSE_FILE, MODE, NOTIFY_URL
```

Set `NOTIFY_URL` (an ntfy topic, for example). Without it, results only reach the journal, and a refused rollback or a failed update is exactly the kind of message that should reach you.

Try it once by hand before enabling the timer. `--dry-run` verifies but never changes the deployment:

```sh
sudo bash -c 'set -a; . /etc/torproxy-updater.env; set +a; /usr/local/sbin/torproxy-update.sh --dry-run'
sudo systemctl daemon-reload
sudo systemctl enable --now torproxy-update.timer
systemctl list-timers torproxy-update.timer
journalctl -u torproxy-update.service     # results of each run
```

Re-copy `verify-image.sh` and `torproxy-update.sh` when they change in the repository; the installed copies don't update themselves.

A deliberate rollback: put the older digest in the compose file yourself and redeploy, or run the updater once with `ALLOW_ROLLBACK=1`.

## Moving from Portainer to a compose file

1. Copy the stack's compose text to `/opt/stacks/torproxy/compose.yaml`, and its environment variables to `/opt/stacks/torproxy/.env` (mode 600).
2. Stop the stack in Portainer without removing its volumes, then `docker compose -p torproxy up -d` in that directory (or deploy the project from the new manager). The same project name reuses the `arti-data` volume, so the proxy keeps its guards.
3. In `/etc/torproxy-updater.env`, set `BACKEND=compose` and remove the `PORTAINER_*` lines. The state directory carries over.

## Tested

In a sandbox, against the real published images and their signatures (Docker 29.10):

- **compose backend:** dry run; update from an older digest (file rewritten in place with owner and mode kept, container healthy, state recorded); "up to date" on the next run; a container that never becomes healthy is rolled back and the file restored.
- **Rollback refused:** with the followed tag pointing at an older, validly signed image, the run exits 1 and the file is unchanged. `ALLOW_ROLLBACK=1` accepts it.
- **Variant swap refused:** `latest` pointing at the bridges image exits 1.
- **Staleness warning**, and an unreachable Portainer, are both reported.
- **portainer backend:** update and "up to date" against Portainer CE 2.45.4.

Not tested: the systemd units under systemd (checked with `systemd-analyze verify` only), an Arcane-managed project on a real Pi, and a notification endpoint.
