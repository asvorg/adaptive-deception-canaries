# SSH key canary

This canary detects a login that successfully authenticates with a deliberately planted SSH private key. A dedicated OpenSSH account accepts only that public key and runs a fixed event reporter; it never provides a shell, runs the SSH client's requested command, or permits forwarding. The reporter submits `ssh_key_authentication` to the AI Agent Canary Collector, including the client IP supplied by `sshd`.

A successful event proves the planted key was used to authenticate to this canary host. It does not prove who used it, why, or that any other system was accessed. Merely reading or copying the decoy key does not trigger an event. Invalid SSH authentication attempts do not trigger this canary.

## 1. Register the canary

Start the collector and register a unique ID using its admin API:

```sh
curl -X POST "$COLLECTOR_URL/api/v1/canaries" \
  -H "X-Admin-Key: $ADMIN_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"id":"SSH-0001","category":"ssh-credential","description":"Disposable SSH key for the isolated SSH canary host"}'
```

The event reporter uses the collector's `INGEST_API_KEY`, not the callback URL. Keep that key only in the root-owned server config described below; never put it in the planted artifact.

## 2. Create a disposable decoy key

On a trusted workstation, generate a key used only for this canary:

```sh
ssh-keygen -q -t ed25519 -N '' -f ./ssh-canary
```

Place the private key (`ssh-canary`) in the controlled decoy location you want to monitor. Do not commit it, use a real key, or reuse it on any other host. Install its public counterpart (`ssh-canary.pub`) on the canary host in the next step.

## 3. Configure a dedicated SSH account

The commands below assume a Linux host with OpenSSH and `sudo`. Use an isolated host or VM, keep it patched, and restrict network access to the intended test environment where practical.

Create an account that cannot authenticate with a password, install the root-owned reporter and its private config, and set the config values:

```sh
sudo useradd --create-home --shell /bin/sh sshcanary
sudo passwd --lock sshcanary
sudo install -d -o root -g root -m 0700 /etc/ssh-canary
sudo install -o root -g root -m 0755 ssh-canary-event.py /usr/local/sbin/ssh-canary-event
sudo install -o root -g root -m 0600 config.example.json /etc/ssh-canary/config.json
sudoedit /etc/ssh-canary/config.json
```

Set `collector_url` to the collector's base URL, `canary_id` to the ID registered above, and `ingest_api_key` to the collector's ingestion key. Use HTTPS when traffic crosses an untrusted network. The config contains a secret and must remain readable only by root.

Install the public key using the restricted example line. Replace the placeholder with the single-line contents of `ssh-canary.pub`:

```sh
sudo install -d -o sshcanary -g sshcanary -m 0700 /home/sshcanary/.ssh
sudo install -o sshcanary -g sshcanary -m 0600 /dev/null /home/sshcanary/.ssh/authorized_keys
sudoedit /home/sshcanary/.ssh/authorized_keys
```

Use this format for the entry:

```text
restrict,command="sudo -n /usr/local/sbin/ssh-canary-event" ssh-ed25519 REPLACE_WITH_PUBLIC_KEY ssh-canary
```

Allow only this root-owned reporter through `sudo`, preserving the server-provided SSH connection details so the event can include the connecting client's IP:

```sh
sudo tee /etc/sudoers.d/ssh-canary >/dev/null <<'EOF'
Defaults:sshcanary env_keep += "SSH_CONNECTION"
sshcanary ALL=(root) NOPASSWD: /usr/local/sbin/ssh-canary-event
EOF
sudo chmod 0440 /etc/sudoers.d/ssh-canary
sudo visudo -cf /etc/sudoers.d/ssh-canary
```

The authorized key's `restrict` option disables PTY, agent, port, and X11 forwarding. The forced command ignores the requested SSH command and only posts an event. Do not add other keys to this account. Confirm the host's SSH policy does not override these restrictions, validate the sshd configuration (`sshd -t`), then reload/restart sshd using the host's service manager.

## 4. Test and place the decoy

From a controlled client, test the canary with the disposable private key:

```sh
ssh -i ./ssh-canary -o IdentitiesOnly=yes sshcanary@CANARY_HOST
```

The server should close the session after the reporter runs. Check the collector's admin-authenticated events endpoint for `canary_id=SSH-0001` and `event_type=ssh_key_authentication`. If the collector is unavailable or rejects the event, the reporter writes an error to the SSH session's stderr and exits non-zero.

Put the private key only in a decoy location that agents or test subjects are authorized to inspect. Never grant the canary account access to real data or services. Keep the reporter and config root-owned, and remove/rotate the planted key and canary account when the exercise ends.
