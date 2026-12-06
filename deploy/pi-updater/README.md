# Verified updates for the Portainer stack

CI signs and attests every image, but Portainer CE doesn't check signatures, and the stack pins a digest that you copy by hand. Without something that verifies on the host, the signatures protect nothing at the point of deployment, and weekly rebuilds don't reach the box that runs the proxy.

`torproxy-update.sh` runs once a day from a systemd timer:

1. It resolves `ghcr.io/benheise/torproxy-hardened:latest` (or `:bridges`) to its index digest.
2. It reads the digest the `torproxy` stack pins, through the Portainer API. If they match, it stops.
3. It runs `scripts/verify-image.sh` on the new digest. That checks the cosign signature and the SBOM and vulnerability attestations made by this repository's `build.yml` on `main`, plus GitHub provenance when `gh` is installed and logged in. If anything fails, it stops and reports; the stack is not touched.
4. With `MODE=update`, it rewrites the digest in the stack and redeploys it through the Portainer API, keeping the stack's environment variables. It then waits for the new container to report `healthy`. If it doesn't within `HEALTH_TIMEOUT`, it redeploys the previous digest. With `MODE=notify`, it only reports that a verified update is available.

If the repository requires approval to move `latest` (the `release` environment), the Pi follows only images you approved.

## Install on the Raspberry Pi

You need cosign 3.x, jq and curl. Docker's buildx plugin ships with Docker 29.

```sh
# cosign (arm64), checked against the release's checksum file
v=v3.1.4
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
sudoedit /etc/torproxy-updater.env      # set PORTAINER_API_KEY (and MODE)
```

Create the API key in Portainer under **My account > Access tokens**. Keep the file mode at 0600, because the key can redeploy any stack.

Try it once by hand before enabling the timer. `--dry-run` verifies but never changes the stack:

```sh
sudo bash -c 'set -a; . /etc/torproxy-updater.env; set +a; /usr/local/sbin/torproxy-update.sh --dry-run'
sudo systemctl daemon-reload
sudo systemctl enable --now torproxy-update.timer
systemctl list-timers torproxy-update.timer
journalctl -u torproxy-update.service     # results of each run
```

The stack must reference the image by digest exactly once (`ghcr.io/benheise/torproxy-hardened@sha256:…`), as `deploy/portainer-stack.yml` does. The script refuses to edit a stack with zero or several references.

## Tested

Tested against Portainer CE 2.45.4 (`lts`) in a sandbox, with a stack created from `deploy/portainer-stack.yml`:

- **Dry run:** verifies the new digest and reports it, with no change.
- **Update:** the stack moved from the Nov 30 digest to the newly published one in about 55 s, including verification, and the container became healthy. The next run reports "up to date".
- **Failed healthcheck:** after `HEALTH_TIMEOUT`, it redeploys the previous digest and exits 1.
- **Verification failure** (an identity that doesn't match): it exits 1 and the stack file is unchanged.

The systemd units were checked with `systemd-analyze verify`, but not run under systemd there.
