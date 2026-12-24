# Deploying xlate, and running it afterwards

From an empty server to a gateway carrying real traffic, and then the part most guides leave out: what to check on day one, what grows, what to back up, how to upgrade, and what each failure looks like.

[TUTORIAL.md](TUTORIAL.md) teaches the product on your own machine. This is about a server. The commands were run in this order on a clean Debian 13 with systemd 257 and nginx, and with Docker 29.

**Contents**

1. [Before you start](#1-before-you-start)
2. [Install](#2-install): [systemd](#with-systemd) or [Docker](#with-docker)
3. [Check that it is really up](#3-check-that-it-is-really-up)
4. [Put TLS in front](#4-put-tls-in-front)
5. [Open the console](#5-open-the-console)
6. [Bring the first integration live](#6-bring-the-first-integration-live)
7. [Turn on alerts, and test them](#7-turn-on-alerts-and-test-them)
8. [The first day](#8-the-first-day)
9. [Back up, and practise the restore](#9-back-up-and-practise-the-restore)
10. [Keep the audit trail in hand](#10-keep-the-audit-trail-in-hand)
11. [Upgrade and roll back](#11-upgrade-and-roll-back)
12. [Rotate credentials](#12-rotate-credentials)
13. [When something is wrong](#13-when-something-is-wrong)
14. [Checklist](#14-checklist)

---

## 1. Before you start

You need:

- **One Linux server** with systemd or Docker. xlate is one static binary and needs no database.
- **A host name and a certificate** for the address your partners will call.
- **Outbound access** from that server to every destination, usually port 443.
- **Somewhere safe for one secret**, the admin token. It opens the console, and the console shows every partner credential.

Two rules hold for the whole life of the deployment:

- **One running xlate per state file and audit trail.** Two copies on the same files overwrite each other. A second copy on the same port refuses to start. One on another port does not notice.
- **The state file is the deployment.** Every account, map and credential is in it, in plaintext. Treat a copy of it like a password vault.

## 2. Install

### With systemd

Build a static binary. With Go installed, from a checkout of this repository:

```sh
CGO_ENABLED=0 go build -trimpath -o xlate .
```

Go 1.21 or later is enough. If it is older than the version pinned in `go.mod`, it fetches that one by itself, which needs outbound access to `proxy.golang.org`. Where `GOTOOLCHAIN=local` is set, as in the official Go container images, it builds with the Go it has instead, which then lacks the security fixes of the pinned one. `go version -m xlate` shows what a binary was built with.

Building on another machine works too: add `GOOS=linux` and `GOARCH=amd64` (or `arm64`) and copy the file over. Then, on the server, from the same checkout:

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin xlate
sudo install -m 0755 xlate /usr/local/bin/xlate
sudo install -d -o xlate -g xlate -m 0700 /var/lib/xlate /var/log/xlate
sudo install -m 0600 -o root -g root deploy/xlate.env.example /etc/xlate.env
sudo install -m 0644 deploy/xlate.service /etc/systemd/system/xlate.service
```

Put your own secrets in the environment file. xlate refuses to start on the ones it ships with, because they are public:

```sh
sudo sed -i "s/^XLATE_ADMIN_TOKEN=.*/XLATE_ADMIN_TOKEN=$(openssl rand -hex 32)/" /etc/xlate.env
sudo sed -i "s/^XLATE_ALERT_SECRET=.*/XLATE_ALERT_SECRET=$(openssl rand -hex 32)/" /etc/xlate.env
```

Start it, now and at every boot:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now xlate
```

The unit listens on `127.0.0.1:8080` only. Nothing outside the server can reach it until step 4.

Put later changes to the flags in a drop-in, not in the unit file, so an upgrade of the unit does not undo them. Step 4 has one.

### With Docker

```sh
docker build -t xlate:0.5.1 .
(umask 077; echo "XLATE_ADMIN_TOKEN=$(openssl rand -hex 32)" > xlate.env)
docker run -d --name xlate --restart unless-stopped --stop-timeout 310 \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:8080:8080 --env-file xlate.env \
  -v xlate-data:/var/lib/xlate xlate:0.5.1
```

What each part is for:

- `xlate.env` holds the token you will sign in with. xlate never prints a token you set, so this file is the only place to read it.
- `--restart unless-stopped` brings it back after a reboot.
- `--stop-timeout 310` lets requests in flight finish. Docker's default is 10 seconds, and xlate may legitimately be waiting on a slow destination for as long as its account's timeout.
- `--read-only`, `--cap-drop ALL` and `--security-opt no-new-privileges` take away what xlate does not need. It writes to its volume and nowhere else.
- `127.0.0.1:8080:8080` keeps plain HTTP off the network. Written as `8080:8080` the port is published on every interface.
- The named volume keeps the state file and the trail. With a bind mount instead, `chown 65532:65532` the host directory first.

To add a flag, repeat the default ones. Anything after the image name replaces them all:

```text
... xlate:0.5.1 -listen :8080 -state /var/lib/xlate/state.json \
  -audit /var/lib/xlate/trail.jsonl -trust-proxy
```

The rest of this guide uses the systemd paths. With Docker, read `journalctl -u xlate` as `docker logs xlate`, `systemctl restart xlate` as `docker restart xlate`, and `/var/log/xlate/trail.jsonl` as `/var/lib/xlate/trail.jsonl` inside the container.

## 3. Check that it is really up

```sh
curl -s --retry 10 --retry-connrefused --retry-delay 1 http://127.0.0.1:8080/healthz
sudo journalctl -u xlate --no-pager -o cat | tail -n 6
```

```text
{"accounts":0,"ok":true,"uptime_sec":4,"version":"0.5.1"}
2026/12/24 18:06:50 xlate 0.5.1 listening on 127.0.0.1:8080
2026/12/24 18:06:50 admin ui: http://127.0.0.1:8080/admin/
2026/12/24 18:06:50 state: /var/lib/xlate/state.json (0 accounts)
2026/12/24 18:06:50 audit: /var/log/xlate/trail.jsonl (verify anytime: xlate -verify-audit /var/log/xlate/trail.jsonl)
2026/12/24 18:06:50 tripwire: >5 refused in 5m0s -> lock
```

`/healthz` says the process is up. It does not test the disk, the destinations or your token, so check those once by hand. Load the token into this shell, then confirm that it opens the control plane and that nothing else does:

```sh
export XL=http://127.0.0.1:8080
export TOK=$(sudo sed -n 's/^XLATE_ADMIN_TOKEN=//p' /etc/xlate.env)
curl -s -o /dev/null -w '%{http_code}\n' $XL/api/admin/accounts
curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $TOK" $XL/api/admin/accounts
```

```text
401
200
```

With Docker, read the token with `sed -n 's/^XLATE_ADMIN_TOKEN=//p' xlate.env`.

Save an account and delete it again. This is the first time xlate writes the state file, so it is the first time wrong ownership or a read-only disk shows:

```sh
curl -s -o /dev/null -w '%{http_code}\n' -X POST $XL/api/admin/accounts \
  -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' -d '{"id":"smoke"}'
curl -s -o /dev/null -w '%{http_code}\n' -X DELETE $XL/api/admin/accounts/smoke -H "Authorization: Bearer $TOK"
```

```text
201
204
```

A `500` here means the save failed. The reason follows `STATE WRITE FAILED` in the log.

Last, the trail and the file modes:

```sh
sudo -u xlate /usr/local/bin/xlate -verify-audit /var/log/xlate/trail.jsonl
sudo ls -l /var/lib/xlate /var/log/xlate /etc/xlate.env
```

Every file should read `-rw-------`.

## 4. Put TLS in front

Partner tokens are bearer credentials, so nobody outside the server should reach xlate over plain HTTP. There are two ways to do it.

This is about calls coming in. Calls going out to an `https://` destination need no setup: under the unit from step 2, xlate resolves names and checks certificates against the system's trust store. For a destination with a private certificate authority, see [step 6](#a-destination-with-its-own-certificate-authority).

### Behind nginx

The better choice: the console stays private, and nginx can slow down a flood before it reaches xlate. In `/etc/nginx/conf.d/xlate.conf`, with your own host name and certificate:

```nginx
limit_req_zone $binary_remote_addr zone=xlate:10m rate=20r/s;

# Method and path only. The default format logs the query string, and on a GET
# or DELETE that is partner data.
log_format xlate '$remote_addr [$time_local] "$request_method $uri" $status $request_time';

server {
    listen 443 ssl;
    server_name xlate.example.com;

    ssl_certificate     /etc/letsencrypt/live/xlate.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/xlate.example.com/privkey.pem;

    access_log /var/log/nginx/xlate.access.log xlate;
    # Below crit, nginx quotes the whole request line, query included.
    error_log  /var/log/nginx/xlate.error.log crit;

    client_max_body_size 2m;     # xlate accepts 2 MiB, nginx stops at 1 by default
    proxy_read_timeout   310s;   # more than the largest timeout_sec you will use

    # Replace the header, never append to it. See -trust-proxy below.
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header Host $host;

    location /t/ {
        limit_req zone=xlate burst=40 nodelay;
        limit_req_status 429;
        proxy_pass http://127.0.0.1:8080;
    }
    location = /healthz {
        proxy_pass http://127.0.0.1:8080;
    }
    # The console and the admin API are not published.
    location / {
        return 404;
    }
}
```

Set `rate` above what your busiest partner sends from one address. A request refused here gets nginx's own HTML page, not xlate's JSON.

Every request now reaches xlate from `127.0.0.1`, so the tripwire would name your own proxy as the attacker. `-trust-proxy` makes it read the address nginx passes on. Add it in a drop-in, `/etc/systemd/system/xlate.service.d/local.conf`:

```ini
[Service]
ExecStart=
ExecStart=/usr/local/bin/xlate \
  -listen 127.0.0.1:8080 \
  -state /var/lib/xlate/state.json \
  -audit /var/log/xlate/trail.jsonl \
  -trip-mode lock \
  -trust-proxy
```

The empty `ExecStart=` clears the original. Leave it out and systemd refuses two commands. Then:

```sh
sudo nginx -t
sudo systemctl daemon-reload
sudo systemctl restart xlate
sudo systemctl reload nginx
curl -s --retry 10 --retry-connrefused --retry-delay 1 $XL/healthz
```

systemd reports a restart as done before xlate is listening. The last line waits for it, and the later steps do the same.

> Use `$remote_addr`, not `$proxy_add_x_forwarded_for`. The second one appends to whatever the client sent, and xlate reads the first entry, so a caller could write any address into your audit trail.

### Without a proxy

xlate can serve HTTPS itself. The console is then on the same public port as the partner URLs, so restrict it with a firewall. In the drop-in:

```ini
[Service]
AmbientCapabilities=CAP_NET_BIND_SERVICE
LoadCredential=cert.pem:/etc/letsencrypt/live/xlate.example.com/fullchain.pem
LoadCredential=key.pem:/etc/letsencrypt/live/xlate.example.com/privkey.pem
ExecStart=
ExecStart=/usr/local/bin/xlate \
  -listen :443 \
  -tls-cert ${CREDENTIALS_DIRECTORY}/cert.pem \
  -tls-key ${CREDENTIALS_DIRECTORY}/key.pem \
  -state /var/lib/xlate/state.json \
  -audit /var/log/xlate/trail.jsonl \
  -trip-mode lock
```

`LoadCredential` hands the key to xlate without making it readable by anyone else, and the capability lets it use port 443 without being root.

**xlate reads the certificate once, at start.** A renewed one is not picked up until a restart, so a renewal that nobody follows with a restart becomes an outage when the old certificate expires. With Certbot, put this in `/etc/letsencrypt/renewal-hooks/deploy/xlate.sh` and make it executable:

```sh
#!/bin/sh
systemctl restart xlate
```

(nginx needs the same treatment with `systemctl reload nginx`. Certbot's nginx plugin does that for you.)

### Check it from outside

From another machine, not from the server:

```text
curl -s https://xlate.example.com/healthz          {"accounts":0,"ok":true,...}
curl -s https://xlate.example.com/admin/           404 behind nginx
curl -s http://xlate.example.com:8080/healthz      must not connect
```

## 5. Open the console

The console is on the server's loopback address. Reach it through SSH from your own machine:

```text
ssh -L 8080:127.0.0.1:8080 you@xlate.example.com
```

Leave that open, browse to `http://localhost:8080/admin/`, and paste the token from `/etc/xlate.env`. It is kept for that browser tab only.

[![Sign-in](docs/screenshots/01-signin.png)](docs/screenshots/01-signin.png)

> The **Integration** card builds its URLs from the address in your browser. Through a tunnel they start with `http://localhost:8080`. Replace that with your public host name before you send one to a partner.

## 6. Bring the first integration live

An account is one pairing: system A, system B, and the field map between them. [The tutorial](TUTORIAL.md) explains each part. On a real server, take the steps in this order, because each one catches a mistake before the next can make it expensive.

**1. Create the account without targets.** It accepts and checks requests, and answers `502 no_target` instead of forwarding. Nothing can reach a real system yet.

```sh
curl -s -o /dev/null -w '%{http_code}\n' -X POST $XL/api/admin/accounts \
  -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' \
  -d '{
    "id": "acme",
    "name": "Acme billing to PSP",
    "a": {"label": "Acme"},
    "b": {"label": "PSP"},
    "map": [
      {"a": "payment_id",  "b": "payment_proof"},
      {"a": "customer.id", "b": "cust_id"},
      {"a": "created_at",  "b": "created_epoch",
       "transform": {"kind": "date", "a_format": "rfc3339", "b_format": "unix"}}
    ]
  }'
```

It prints `201`. Drop `-o /dev/null` to read the reason if it does not.

**2. If you do not know their fields yet, let them show you.** Open the account, press **Start · 60 min** on the **Field discovery** card, and ask the partner to send one request. Paths and types are recorded, never values. The window closes by itself after an hour and forgets what it recorded, so add the pairs you need before then.

[![Field discovery](docs/screenshots/05-discovery-contoso.png)](docs/screenshots/05-discovery-contoso.png)

**3. Dry-run both directions** with a realistic message, on the **Dry run** card or here:

```sh
curl -s -X POST $XL/api/admin/accounts/acme/test \
  -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' \
  -d '{"direction":"a2b","payload":{"payment_id":"P-1","customer":{"id":"C-1"},"created_at":"2026-12-24T09:00:00Z"}}'
```

```json
{"applied":3,"translated":{"created_epoch":1798102800,"cust_id":"C-1","customer":{},"payment_proof":"P-1"},"warnings":[]}
```

`warnings` should be empty. Look at what crossed without being renamed, too: here `customer` still shows, as an empty object.

**4. Decide the account's options.** The defaults suit a first test, not always production:

| Setting | Default | Change it when |
|---|---|---|
| `drop_unmapped` | off | the other side must not see fields you did not map. Turn it on for any side that may `GET` or `DELETE` |
| `strict_transforms` | off | a wrong date is worse than a refused message |
| `rate_limit_per_min` | none | a partner has an agreed quota |
| `timeout_sec` | 15 | the destination is slower than that. Keep it under your proxy's read timeout |
| `inbound_methods` | `POST` | a side needs `GET`, `PUT`, `PATCH` or `DELETE` |

**5. Set the target and its credential**, `target_url` and `outbound_token` of the side that receives. Use the destination's test environment first if it has one. In the console, fill in the fields and press **Save**. Over the API a `PUT` replaces the document, so send all of it.

**6. Send one real request yourself**, as the partner would, through the public address:

```text
curl -i -X POST https://xlate.example.com/t/acme/a2b \
  -H "Authorization: Bearer <side A's inbound token>" \
  -H 'Content-Type: application/json' -H 'Idempotency-Key: first-1' \
  -d '{"payment_id":"P-1","customer":{"id":"C-1"},"created_at":"2026-12-24T09:00:00Z"}'
```

Check three things: the status is the destination's own, `X-Xlate-Applied` counts the fields you expect, and there is no `X-Xlate-Warnings` header. Then ask the destination what it received.

**7. Hand over**: each side gets its URL and its own inbound token, by a channel you would use for a password. Tell them two things that save a support call:

- Branch on `code` in an error body, never on the text.
- Send an `Idempotency-Key` with every write. A `502` can mean that the destination acted and the answer was lost, and the key is what makes a retry safe.

### A destination with its own certificate authority

If a destination's certificate is self-signed or comes from a private authority, the partner gets `502 upstream_failed`, and the **Activity** row reads `tls: failed to verify certificate: x509: certificate signed by unknown authority`. xlate has no setting that skips the check. Give the server the authority's root certificate instead:

```sh
sudo cp partner-root.crt /usr/local/share/ca-certificates/partner-root.crt
sudo update-ca-certificates
sudo systemctl restart xlate
```

The restart matters, because xlate reads the trust store once, at start. With Docker, add this line to `docker run` and create the container again. The public authorities stay trusted:

```text
  -v "$PWD/partner-root.crt":/etc/ssl/certs/partner-root.crt:ro \
```

## 7. Turn on alerts, and test them

Without a webhook the tripwire still locks an account under attack, and nobody is told. xlate posts JSON to one URL:

```json
{"event":"tripwire","account":"acme","count":6,"mode":"lock","action_taken":"ingest locked",
 "lock_sec":900,"top_ips":[{"ip":"203.0.113.9","count":6}],"trip_number":1}
```

(It also carries `instance`, `ts`, `window_sec`, `first_at` and `last_at`.) Slack and Teams expect their own message format, so they need a small relay in between.

Add the URL to the `ExecStart` in your drop-in, after a `\` on the line before it, then `daemon-reload` and restart as in step 4:

```text
  -alert-webhook https://ops.example.com/hooks/xlate
```

The signing key is `XLATE_ALERT_SECRET` from `/etc/xlate.env`. The receiver should refuse anything it cannot verify:

```python
import hashlib, hmac

def genuine(secret: bytes, body: bytes, header: str) -> bool:
    want = "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(want, header or "")   # header: X-Xlate-Signature
```

**Then fire one on purpose.** An alert you have never seen arrive is a guess. Use a throwaway account, because this locks it:

```sh
curl -s -o /dev/null -X POST $XL/api/admin/accounts \
  -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' -d '{"id":"drill"}'
for i in 1 2 3 4 5 6; do
  curl -s -o /dev/null -w '%{http_code} ' -X POST $XL/t/drill/a2b \
    -H 'Authorization: Bearer wrong-on-purpose' -d '{}'
done; echo
sleep 15   # long enough for both attempts
sudo grep -o '"event":"alert[^}]*' /var/log/xlate/trail.jsonl | tail -n 1
curl -s -o /dev/null -X DELETE $XL/api/admin/accounts/drill -H "Authorization: Bearer $TOK"
```

```text
401 401 401 401 401 401
"event":"alert.sent","detail":{"attempt":1,"event":"tripwire","url":"https://ops.example.com"
```

`alert.failed` says why it did not arrive. The receiver has five seconds to answer, a redirect counts as a failure, and there is one retry.

## 8. The first day

Most problems with a new integration show in the first few hundred requests. Look at these:

| Where | Healthy | Otherwise |
|---|---|---|
| Dashboard, **Refused** | near zero | a partner has the wrong token, or someone is guessing |
| Dashboard, **Translation warnings** | zero | a date format does not match, or two fields collide. The activity log shows which requests |
| Dashboard, **Upstream failures** | zero | see [When something is wrong](#13-when-something-is-wrong) |
| **Latency** | close to the destination's own | xlate adds about a millisecond |
| Activity, status against upstream | the same | a `502` with an upstream status means that the destination answered and the answer was unusable |

[![Activity](docs/screenshots/06-activity.png)](docs/screenshots/06-activity.png)

Then give your monitoring something to watch. A process that is up can still be failing, so check for these as well as `/healthz`:

| Watch | Because |
|---|---|
| `GET /healthz` is `200` | the process is up |
| `STATE WRITE FAILED` in the log | an admin change was refused and rolled back: full disk, wrong ownership |
| `AUDIT WRITE FAILED` in the log | traffic is flowing without a record |
| `alert delivery failed` in the log | the tripwire fired and nobody was told |
| `panic serving` in the log | a bug. The request got a `500`. Please report it |
| `admin auth denied` in the log | someone is trying tokens on the control plane |
| free space under `/var/log/xlate` | the trail only grows, see step 10 |

```sh
sudo journalctl -u xlate --since -1d -o cat | grep -E 'WRITE FAILED|delivery failed|panic serving|auth denied' || echo clean
```

On the first day this shows one `admin auth denied` from `127.0.0.1`: the request without a token in step 3.

Counters, the activity log, lockouts, rate-limit allowances and discovered fields live in memory. A restart clears them. Accounts, tokens and the audit trail survive.

## 9. Back up, and practise the restore

Back up the state file after every change to an account, and at least daily. xlate replaces it in one step, so a plain copy taken while it runs is always complete:

```sh
sudo install -m 0600 /var/lib/xlate/state.json /root/xlate-state-$(date +%F).json
```

With Docker: `docker cp xlate:/var/lib/xlate/state.json ./xlate-backup.state.json`.

The copy holds every credential. Encrypt it before it leaves the server. Keep `/etc/xlate.env` somewhere safe as well, though losing it only costs you a new admin token.

Restoring is worth doing once before you need it:

```sh
sudo systemctl stop xlate
sudo install -m 0600 -o xlate -g xlate /root/xlate-state-$(date +%F).json /var/lib/xlate/state.json
sudo systemctl start xlate
curl -s --retry 10 --retry-connrefused --retry-delay 1 $XL/healthz
```

`accounts` should be the number you expect.

**A restore brings back every token as it was when the copy was made.** One that has been rotated since is valid again, and the new one is not. If you rotated it because it leaked, rotate it again now.

With Docker, do not use `docker cp` to put it back. It writes the file as root, and xlate does not run as root:

```sh
docker stop xlate
docker run --rm -v xlate-data:/data -v "$PWD":/backup alpine \
  install -m 0600 -o 65532 -g 65532 /backup/xlate-backup.state.json /data/state.json
docker start xlate
```

## 10. Keep the audit trail in hand

The trail is append-only and xlate does not rotate it. A delivered request takes about 375 bytes, so a million requests are about 375 MB. xlate reads the whole file when it starts, to pick up the chain where it ended: a million records add about four seconds.

**Never let logrotate or anything else truncate it.** xlate keeps writing where it was, which leaves a gap of zero bytes and a trail that no longer verifies. Renaming it under a running xlate does not work either: xlate goes on writing to the renamed file.

Rotate it with a stop and a start. Record the count and the tail that the verifier prints, because that is what proves later that the archive is whole:

```sh
sudo systemctl stop xlate
sudo -u xlate /usr/local/bin/xlate -verify-audit /var/log/xlate/trail.jsonl
sudo mv /var/log/xlate/trail.jsonl /var/log/xlate/trail-$(date +%F).jsonl
sudo systemctl start xlate
curl -s --retry 10 --retry-connrefused --retry-delay 1 $XL/healthz
sudo gzip /var/log/xlate/trail-$(date +%F).jsonl
```

```text
audit chain OK: 48213 records, tail 5dc072ac0ffb…
```

The new file starts a new chain. To check an archive, `gunzip` a copy and run the verifier on it.

Verify on a schedule, not only when you suspect something. Keep the count and the tail it prints, off the host. The chain shows a record that was edited, inserted, reordered, or removed from the start or the middle. It cannot show that the newest records were removed or that the whole file was replaced, but your note can: until you rotate the file, the count never goes down and the tail you wrote down stays in it. The command exits non-zero on failure, so a cron job is enough. It takes about 12 seconds for a million records. On a busy gateway it can catch the last line half written and call it torn. Run it again before you worry.

Someone with write access to the server could rebuild the chain. If that matters to you, ship the file to another machine as it is written, with any log shipper, and compare tails. Run the shipper as root or as `xlate`: xlate sets the file back to mode `0600` at every start.

## 11. Upgrade and roll back

Read [CHANGELOG.md](CHANGELOG.md) first. Then back up, because the copy is also your way back:

```sh
sudo install -m 0600 /var/lib/xlate/state.json /root/xlate-state-before-upgrade.json
sudo cp /usr/local/bin/xlate /usr/local/bin/xlate.previous
sudo install -m 0755 xlate /usr/local/bin/xlate
sudo systemctl restart xlate
curl -s --retry 10 --retry-connrefused --retry-delay 1 $XL/healthz
```

A restart finishes the requests in flight first. That can take as long as your largest account timeout plus five seconds, and new requests are refused meanwhile, so choose a quiet moment.

With Docker, build the new tag, then `docker stop xlate`, `docker rm xlate` and `docker run` as in step 2 with the new tag. The volume carries over. Stop the old container before you start the new one: two on the same volume damage the trail.

**To roll back, put back the binary and the state file.** An older xlate ignores settings it does not know, and drops them from the file the next time it saves. An account can lose its rate limit, its strict mode and its allowed methods that way, without an error:

```sh
sudo systemctl stop xlate
sudo install -m 0755 /usr/local/bin/xlate.previous /usr/local/bin/xlate
sudo install -m 0600 -o xlate -g xlate /root/xlate-state-before-upgrade.json /var/lib/xlate/state.json
sudo systemctl start xlate
curl -s --retry 10 --retry-connrefused --retry-delay 1 $XL/healthz
```

Changes made to accounts since the upgrade are lost, so make them again. That includes rotated tokens: the old ones are valid again until you rotate them once more.

## 12. Rotate credentials

| Credential | How | Effect |
|---|---|---|
| Admin token | new value in `/etc/xlate.env`, restart | every open console returns to the sign-in screen |
| Alert secret | new value in `/etc/xlate.env`, restart | change it at the receiver at the same moment |
| A partner's inbound token | **Rotate** in the account editor | the old one stops **at once**. There is no overlap, so agree on a time |
| An outbound token the destination gave you | type the new one in the editor, **Save** | the next request uses it |
| An outbound token you chose | **Rotate**, then give the new one to the destination | calls fail until they accept it |

```sh
sudo sed -i "s/^XLATE_ADMIN_TOKEN=.*/XLATE_ADMIN_TOKEN=$(openssl rand -hex 32)/" /etc/xlate.env
sudo systemctl restart xlate
curl -s --retry 10 --retry-connrefused --retry-delay 1 $XL/healthz
export TOK=$(sudo sed -n 's/^XLATE_ADMIN_TOKEN=//p' /etc/xlate.env)
```

With Docker, `docker restart` keeps the old environment. Remove the container and run it again with the edited `xlate.env`.

Lost the admin token? The same commands give you a new one. Nothing else depends on it.

## 13. When something is wrong

### It does not start

`sudo journalctl -u xlate -n 20 -o cat` shows one line that says why:

| Message | Cause and fix |
|---|---|
| `admin token is still the placeholder from the example file` | step 2: put your own values in `/etc/xlate.env`. The same line exists for the alert secret |
| `admin token must be at least 16 characters` | the value is too short, or was cut when it was pasted |
| `-alert-webhook must be an absolute http(s) URL` | the `https://` is missing |
| `listen: ... address already in use` | another program has the port, or a second xlate. `sudo ss -ltnp` names it |
| `listen: ... permission denied` | a port below 1024 without `CAP_NET_BIND_SERVICE`, see step 4 |
| `audit: open ...: permission denied` | `/var/log/xlate` does not belong to `xlate`. With Docker, a bind mount that is not owned by `65532` |
| `state: parse state ...` | the state file is damaged. xlate stops here so that it does not come up empty and refuse everyone. Restore a backup |
| `-tls-cert and -tls-key must be set together`, `tls: ...` | a certificate path is missing, wrong or not readable |

### A partner reports an error

Ask for the `code` in the response body, then find the request under **Activity**.

| `code` | Usual cause | Fix |
|---|---|---|
| `auth_invalid` (401) | A's token used on `b2a` or the other way round, or a token rotated since | send them the right one. Six of these in five minutes lock the account |
| `account_locked` (429) | the tripwire fired, for everyone on that account | find the source in the `tripwire.trip` record, stop it, then **Reset tripwire** |
| `account_disabled` (403) | switched off, or frozen by the tripwire | re-enable the account, then reset the tripwire |
| `rate_limited` (429) | over the account's own limit | they wait for `Retry-After`, or you raise it |
| `method_not_allowed` (405) | that side may not use the method | allow it on the account |
| `bad_json`, `validation_failed` (400) | not one JSON object, or a header or query xlate refuses | the message says which |
| `transform_failed`, `array_invalid` (422) | data that does not fit the map | `fields` names the paths. Nothing was forwarded |
| `no_target` (502) | the receiving side has no `target_url` | set it |
| `upstream_failed` (502) | the destination could not be reached | the **Activity** row has the reason: DNS, timeout, refused connection |
| `upstream_failed` (502), with `certificate signed by unknown authority` under **Activity** | the destination's certificate is self-signed or from a private authority | install its root certificate and restart, see [step 6](#a-destination-with-its-own-certificate-authority) |
| `upstream_read`, `upstream_oversize`, `upstream_invalid` (502) | it answered, but the answer broke off, was over `-max-body`, or did not fit the map | **the destination may have acted.** Check there before anyone retries |
| an HTML page, not JSON | nginx answered, not xlate: a rate limit, a body over `client_max_body_size`, or xlate is down | look in the nginx access log |

### Someone keeps locking an account

Account ids are not secret, and in `lock` mode anyone who knows one can lock that account by sending bad tokens. The trail names the sources:

```sh
sudo grep '"event":"tripwire.trip"' /var/log/xlate/trail.jsonl | tail -n 3
```

Block them at the firewall or in nginx. If they keep moving, run with `-trip-mode alert` for a while: you are still told, and the partner stays connected. The tokens xlate generates are 192 random bits, so guessing one is not a realistic threat.

### The audit trail does not verify

Do not edit the file. Copy it first, then read the message:

- `final record is torn`: the power failed, or the verifier caught a line half written. xlate repairs it at the next start.
- `unparseable record`, with zero bytes in the file: something truncated it (step 10), or two copies wrote to it.
- `record tampered` or `chain break`: a line was changed, removed or added. Compare with your off-host copy to find out which.

Once you have the copy, rotate the trail as in step 10 so that new records start a clean chain.

## 14. Checklist

Before the first partner gets a URL:

- [ ] `/etc/xlate.env` holds your own token and secret, mode `0600`
- [ ] port 8080 cannot be reached from outside, and `https://` works
- [ ] `/admin/` answers 404 from outside
- [ ] the proxy sets `X-Forwarded-For` to `$remote_addr`, and xlate runs with `-trust-proxy`
- [ ] both directions dry-run without warnings
- [ ] one real request went through the public address, and the destination confirmed what it received
- [ ] a test alert arrived, and the receiver checks its signature
- [ ] a backup was restored once
- [ ] monitoring watches `/healthz`, the log lines in step 8, and free disk space

Every month:

- [ ] verify the audit trail, and rotate it if it has grown
- [ ] check that the certificate is renewing
- [ ] read the [releases](https://github.com/dboudreau00/xlate/releases) for a security fix
- [ ] delete or disable accounts nobody uses. Each one is a pair of live credentials
