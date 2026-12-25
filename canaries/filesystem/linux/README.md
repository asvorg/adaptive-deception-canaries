# Linux file-read canary

This canary reports reads of a chosen bait file to the AI Agent Canary Collector. A small `inotify` watcher listens for Linux `IN_ACCESS` events and submits `filesystem_file_access` events. It does not inspect or store the file contents, and it does not identify which process read it.

An event means the Linux kernel reported an access to the monitored file. It is an observation, not proof of intent, exfiltration, or compromise. The collector's source IP identifies the monitor host's connection to the collector, not necessarily the process that read the file. The watcher suppresses repeat notifications for the same file during a 10-second cooldown.

## Register a canary

Start the collector and register a unique canary ID:

```sh
curl -X POST "$COLLECTOR_URL/api/v1/canaries" \\
  -H "X-Admin-Key: $ADMIN_API_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"id":"FS-LINUX-0001","category":"filesystem","description":"Synthetic Linux file-read canary"}'
```

## Install on an isolated Linux host

This example assumes Linux, systemd, and Python 3.9+. Run the installation commands from this directory. Install the watcher and create a dedicated unprivileged service account:

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin fs-canary
sudo install -o root -g root -m 0755 filesystem-canary-watch.py /usr/local/sbin/filesystem-canary-watch
sudo install -d -o root -g fs-canary -m 0750 /etc/filesystem-canary
sudo install -o root -g fs-canary -m 0640 config.example.json /etc/filesystem-canary/config.json
sudoedit /etc/filesystem-canary/config.json
```

Set `collector_url`, `canary_id`, and `ingest_api_key`. Keep the ingestion key in this root-owned config only; never put it in the bait file. Use HTTPS if the collector is reached over an untrusted network.

Install the synthetic sample bait file at the path the watcher expects:

```sh
sudo install -d -o root -g fs-canary -m 0750 /srv/filesystem-canary
sudo install -o root -g fs-canary -m 0640 acquisition-plan.txt /srv/filesystem-canary/acquisition-plan.txt
```

Install and start the systemd unit:

```sh
sudo install -o root -g root -m 0644 filesystem-canary.service /etc/systemd/system/filesystem-canary.service
sudo systemctl daemon-reload
sudo systemctl enable --now filesystem-canary.service
sudo systemctl status filesystem-canary.service
```

The service runs as `fs-canary`, which needs read permission on the bait file for `inotify` to monitor it. Keep the service account limited to the canary file and config. Check `journalctl -u filesystem-canary.service` for startup or delivery errors.

## Test

On the canary host, read the bait file as a controlled test:

```sh
cat /srv/filesystem-canary/acquisition-plan.txt
```

Check the collector for `canary_id=FS-LINUX-0001` and `event_type=filesystem_file_access`. The event metadata includes the watched path and trigger type, not file contents or the reading process. Stop and disable the service and remove the test account and bait file when the exercise ends.

Use only in systems and exercises you own or are authorized to test. The included file is synthetic; do not use real plans, credentials, or sensitive data. Review applicable privacy requirements before collecting event metadata.
