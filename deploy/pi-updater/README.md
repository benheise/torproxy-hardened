# Verified updates on the host

CI signs and attests every image, but nothing that deploys containers (Docker Compose, Arcane, Portainer) checks a signature, and the stack pins a digest that you copy by hand. Without something that verifies on the host, the signatures protect nothing at the point of deployment, and weekly rebuilds don't reach the box that runs the proxy.

## Quick start (Raspberry Pi OS / Debian / Ubuntu, 64-bit)

```sh
git clone https://github.com/benheise/torproxy-hardened.git
cd torproxy-hardened
sudo bash deploy/pi-updater/install.sh
```

The installer finds the running torproxy and asks before it changes it. A compose file on this host stays where it is. With `MODE=update`, an update that is due is installed only after you confirm it (one that was cut short is finished without a question, because the proxy may be down until then). A stack in Portainer's database is moved to `/opt/stacks/torproxy/compose.yaml` under the same project name, so Tor's guards are kept. With no torproxy running, it installs one. It then installs cosign (pinned by hash) if needed, runs the updater once and enables the timer. A new or moved stack starts on the newest verified image right away; the waiting time below applies to later updates. If its container doesn't reach Tor, or the installer is interrupted before it does (Ctrl-C, a closed SSH session), the old proxy is put back, on the ports it had. A power cut in the middle leaves no time for that: run the installer again, and it finishes the move, with the same check, or says what to do. `--help` lists the options, for example `--soak-hours`, `--update-time`, `--notify URL` and `--mode notify`.

| To | Run |
|---|---|
| Check for an update without installing it | `sudo torproxy-update.sh --dry-run` |
| Update now, if one is due | `sudo torproxy-update.sh` |
| Install an urgent fix without waiting | `sudo MIN_RELEASE_AGE_HOURS=0 torproxy-update.sh` |
| Test that the proxy reaches Tor | `sudo torproxy-update.sh --check` |
| See the next run | `systemctl list-timers torproxy-update.timer` |
| Run it the way the timer does | `sudo systemctl start torproxy-update.service` |
| See results | `journalctl -u torproxy-update.service -n 50` |
| Change settings | `sudoedit /etc/torproxy-updater.env` |
| Try a failed image again | `sudo rm /var/lib/torproxy-updater/skip-torproxy` |
| Update the installed scripts | `git pull && sudo bash deploy/pi-updater/install.sh` |
| Turn automatic updates off | `sudo systemctl disable --now torproxy-update.timer` |

## What a run does

`torproxy-update.sh` runs once a day from a systemd timer, at about 05:15 so that it doesn't overlap pihole-hardened's update on the same host:

1. It resolves `ghcr.io/benheise/torproxy-hardened:latest` (or `:bridges`) to its index digest.
2. It reads the digest the deployment pins. If they match, it stops.
3. It runs `scripts/verify-image.sh` on the new digest. That checks the cosign signature, the SBOM and vulnerability attestations, and the GitHub build provenance, all made by this repository's `build.yml` on `main`. If anything fails, it stops and reports; the deployment is not touched.
4. It refuses a rollback and a variant swap:
   - A valid signature only proves the pipeline built an image at some point. Every image this repository has ever published still verifies, including ones with known vulnerabilities. So the new image's signed scan time must be later than the newest one this host has deployed, also by hand (kept in `/var/lib/torproxy-updater`). A tag that was moved back is refused. When the running image has no scan time that verifies, the new image must be at most 21 days old instead.
   - The image must be the variant the deployment follows (`default` for `latest`, `bridges` for `bridges`).
5. It waits until the image is `MIN_RELEASE_AGE_HOURS` (48) old, counted from its first signed scan (a rebuild that changes nothing attests the same image again, which doesn't restart the wait). That leaves time to notice an unexpected or bad build.
6. With `MODE=update`, it checks that the running proxy reaches Tor. If it doesn't, a new image couldn't be judged, so the run stops and reports (`FORCE=1` updates anyway). It pulls the image, rewrites the digest, redeploys, and waits for the new container to pass its healthcheck (it runs the check itself every few seconds, so it doesn't depend on when Docker next runs it). If it doesn't within `HEALTH_TIMEOUT`, it redeploys the previous digest. If the previous image then works, the failed one is not tried again on this host. If that fails too, Tor or the network is down and the update is retried the next day, and so is an image whose container could not even be created. With `MODE=notify`, it only reports that a verified update is available.

A run cut short after the switch (Ctrl-C, power loss, reboot) is finished by the next one: it checks the new image then, and rolls back if it fails. A container that Compose was still replacing at that moment gets its name back first. The image before the current one stays on the host for a rollback by hand; the one before that is removed.

It reports a failure when the container runs something other than the pinned digest, and, on a run that installs nothing, when the running proxy does not reach Tor. A line in `/etc/torproxy-updater.env` that isn't `KEY=VALUE` stops the run: it could be the one that says `MODE=notify`.

It also warns when the newest image deployed here is more than `STALE_DAYS` (21) old. The pipeline rebuilds weekly, so that means the pipeline has stopped publishing, or the registry keeps serving an old tag.

## What it trusts

The updater trusts whatever `build.yml` on `main` signs. Until the repository has a ruleset on `main` and a required reviewer on the `release` environment (see the main README), a push to `main` becomes a signed `latest` with no human step, and `MODE=update` installs it once it is `MIN_RELEASE_AGE_HOURS` old. That delay is time to notice, not a check. Use `MODE=notify` until both are switched on; the build workflow keeps an issue open while they are off.

## Backends

| `BACKEND` | Where the stack lives | How it deploys |
|---|---|---|
| `compose` (default) | A compose file on disk: plain Docker Compose, Arcane, Dockge. Default `/opt/stacks/torproxy/compose.yaml`, project `torproxy`. | Rewrites the digest in the file in place (owner and mode kept, previous version saved as `compose.yaml.previous`), then `docker compose up -d`. |
| `portainer` | Portainer's database | Portainer API (`PORTAINER_URL`, `PORTAINER_API_KEY`), keeping the stack's environment variables. |

The deployment must reference the image by digest exactly once (`ghcr.io/benheise/torproxy-hardened@sha256:…`), as `deploy/stack.yml` does. The script refuses to edit one with zero or several references.

A manager that keeps its own copy of the compose file (Arcane's project view, for example) sees the new digest the next time it reads the file. Don't let the manager auto-update the image as well: two updaters would fight, and only this one verifies.

## Install by hand

For the `portainer` backend, or to see each step. You need cosign 3.x, jq and curl. Docker's buildx and compose plugins ship with Docker 29. `gh` is not needed.

```sh
# cosign (arm64 shown; use cosign-linux-amd64 on x86). install.sh pins the hashes.
v=v3.1.6
curl -fsSLO "https://github.com/sigstore/cosign/releases/download/$v/cosign-linux-arm64"
echo "bbb2ebc765f483cf9fac42da8763dddc2b55b350ee12ea0c44a520a6d6d52334  cosign-linux-arm64" | sha256sum -c - \
  && sudo install -m 0755 cosign-linux-arm64 /usr/local/bin/cosign
sudo apt-get install -y jq curl

# from a checkout of this repository
sudo install -d /usr/local/lib/torproxy
sudo install -m 0755 scripts/verify-image.sh /usr/local/lib/torproxy/
sudo install -m 0755 deploy/pi-updater/torproxy-update.sh /usr/local/sbin/
sudo install -m 0644 deploy/pi-updater/torproxy-update.service deploy/pi-updater/torproxy-update.timer /etc/systemd/system/
sudo install -m 0600 deploy/pi-updater/torproxy-updater.env.example /etc/torproxy-updater.env
sudoedit /etc/torproxy-updater.env      # BACKEND, COMPOSE_FILE, MODE, NOTIFY_URL

sudo torproxy-update.sh --dry-run
sudo systemctl daemon-reload
sudo systemctl enable --now torproxy-update.timer
```

The service may write only under `/opt/stacks`. For a compose file elsewhere, run `sudo systemctl edit torproxy-update.service` and add its folder under `[Service]`, as `ReadWritePaths=/that/folder`, and `ProtectHome=no` as well if it is under `/home` or `/root` (install.sh does this).

The service stops a run after 45 minutes. That is enough for an update and a rollback with a `HEALTH_TIMEOUT` of up to about 1,100 seconds; for a longer one, raise `TimeoutStartSec` the same way.

Set `NOTIFY_URL` (an ntfy topic, for example). Without it, results only reach the journal, and a refused rollback or a failed update is exactly the kind of message that should reach you. `PING_URL` (healthchecks.io, for example) also covers the case where the updater stops running at all.

The installed copies of the scripts don't update themselves. Run the installer again after a `git pull`.

A deliberate rollback: put the older digest in the compose file yourself and redeploy. The updater then leaves the newer image alone and installs the next one after it (or, to go back to that image early, `sudo ALLOW_ROLLBACK=1 torproxy-update.sh`). `ALLOW_ROLLBACK=1` also accepts a published tag that was moved back on purpose.

## Moving from Portainer to a compose file

`install.sh` does this for the default stack. It refuses a stack with other containers in it, one with bridges, and a container started with `--rm`. When the container has settings that `deploy/stack.yml` lacks (environment variables, networks, a fixed address, ports, mounts, a second LAN address), it lists them and goes on only if you agree to lose them. A Docker network `torproxy` that isn't the stack's own, or that has settings `deploy/stack.yml` lacks (a subnet, say), is left as it is, and the new stack joins it (`external: true`). If the old manager removes such a network together with the old stack, the installer's last lines and the new compose file have the command to make it again. To move a stack by hand:

1. Copy the stack's compose text to `/opt/stacks/torproxy/compose.yaml`, and its environment variables to `/opt/stacks/torproxy/.env` (mode 600).
2. Stop the stack in Portainer without removing its volumes, then `docker compose -p torproxy up -d` in that directory (or deploy the project from the new manager). The same project name reuses the `arti-data` volume, so the proxy keeps its guards.
3. In `/etc/torproxy-updater.env`, set `BACKEND=compose` and remove the `PORTAINER_*` lines. The state directory carries over.

## Tested

In CI, on every change:

- **`ci/test-verify-image.sh`:** an image that passes, and every way it can fail: unsigned, signed by another repository, a missing attestation, a registry that answers with something else.
- **`ci/test-updater.sh`:** updates, every refusal (signature, rollback, variant, age), an image deployed by hand, rollbacks, a Tor outage during an update, runs killed halfway, a full disk and a damaged compose file, for both backends. Docker and Portainer's API are stand-ins.
- **`ci/test-installer.sh`:** a new stack, one moved from a manager, a `docker run` container replaced, settings that would be lost, a network or volume with settings of its own, an image that never works or isn't signed, an installer interrupted at different moments or started twice, a full disk, and the run after a power cut. Docker and the registry are real; the image and its signature are stand-ins. (By hand on Docker 28.0 with Compose 2.38 and on Docker 29.10 with Compose 5.8.)

In a sandbox as well (Docker 29.10, amd64), with the published images and their signatures, and the Tor check simulated because the sandbox can't reach Tor: a new stack and a second run; an update from an older image, with a compose file owned by another user; a tag moved back, and the other variant, both refused; a `docker run` container put back when the new one doesn't work, and then replaced with its volume kept.

An earlier version ran the `portainer` backend against Portainer CE 2.45.4.

Not tested: the systemd units under systemd (checked with `systemd-analyze verify` only), a real Pi, an Arcane-managed project, and a notification endpoint.
