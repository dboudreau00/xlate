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
- **2.5 GB of memory for xlate**, if partners may send many messages of the default maximum, 2 MiB, at once. Translating one can take 160 MB. xlate works on four large ones at a time and lets the others wait: a hundred at once took it to between 700 MB and 1.9 GB, depending on what was in them. On a smaller server, add the line `GOMEMLIMIT=1GiB` to the environment file of step 2: the same hundred then stayed under 1.1 GB and took about as long. Ordinary messages of a few kilobytes need next to nothing. The need grows with `-max-body`, so lower it if your messages are small.
- **A host name and a certificate** for the address your partners will call.
- **Outbound access** from that server to every destination, usually port 443.
- **Somewhere safe for one secret**, the admin token. It opens the console, and the console shows every partner credential.

Two rules hold for the whole life of the deployment:

- **One running xlate per state file and audit trail.** Two copies on the same files overwrite each other. On one server a second copy refuses to start, on whatever port: xlate holds a lock on both files, in an empty `.lock` file beside each. Leave those files there. The lock also holds between containers on one Docker host that share a volume or a directory. Do not count on it where two servers share the files.
- **The state file is the deployment.** Every account, map and credential is in it, in plaintext. Treat a copy of it like a password vault.

## 2. Install

### With systemd

Build a static binary. With Go installed, from a checkout of this repository:

```sh
CGO_ENABLED=0 go build -trimpath -o xlate .
```

Go 1.21 or later is enough. If it is older than the version pinned in `go.mod`, it fetches that one by itself, which needs outbound access to `proxy.golang.org`. Where `GOTOOLCHAIN=local` is set, as in the official Go container images, it uses the Go it has instead: one older than 1.27 refuses (`go.mod requires go >= 1.27.0`), and an older 1.27 lacks the security fixes of the pinned one. `go version -m xlate` shows what a binary was built with.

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

Build the image, write both secrets, and keep the command that starts the container in a file. Later steps add to that command, and an upgrade changes only the tag in it:

```sh
docker build -t xlate:0.5.4 .
(umask 077; printf 'XLATE_ADMIN_TOKEN=%s\nXLATE_ALERT_SECRET=%s\n' \
  "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" > xlate.env)
cat > run-xlate.sh <<'EOF'
docker run -d --name xlate --restart unless-stopped --stop-timeout 330 \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:8080:8080 --env-file xlate.env \
  -v xlate-data:/var/lib/xlate xlate:0.5.4
EOF
sh run-xlate.sh
```

What each part is for:

- `xlate.env` holds the token you will sign in with, and the key that signs alerts. xlate never prints a token you set, so this file is the only place to read it.
- `--restart unless-stopped` brings it back after a reboot.
- `--stop-timeout 330` lets requests in flight finish. Docker's default is 10 seconds, and xlate may legitimately be waiting on a slow destination for as long as its account's timeout.
- `--read-only`, `--cap-drop ALL` and `--security-opt no-new-privileges` take away what xlate does not need. It writes to its volume and nowhere else.
- `127.0.0.1:8080:8080` keeps plain HTTP off the network. Written as `8080:8080` the port is published on every interface.
- The named volume keeps the state file and the trail. With a bind mount instead, `chown 65532:65532` the host directory first.

To add a flag, repeat the default ones. Anything after the image name replaces them all:

```text
... xlate:0.5.4 -listen :8080 -state /var/lib/xlate/state.json \
  -audit /var/lib/xlate/trail.jsonl -trust-proxy
```

The rest of this guide uses the systemd paths and gives the Docker form where more than a word differs. These come up often:

| To | With Docker |
|---|---|
| read the log | `docker logs xlate 2>&1`. xlate logs to stderr, and without `2>&1` a `grep` after it sees nothing |
| use a changed `run-xlate.sh` or `xlate.env` | `docker stop xlate && docker rm xlate && sh run-xlate.sh`. A `docker restart` keeps the old flags and secrets |
| verify the trail while xlate runs | `docker exec xlate /usr/local/bin/xlate -verify-audit /var/lib/xlate/trail.jsonl` |
| search the trail | `docker cp xlate:/var/lib/xlate/trail.jsonl - \| tar -xO \| grep ...`. The image has no shell |

## 3. Check that it is really up

```sh
curl -s --retry 10 --retry-connrefused --retry-delay 1 http://127.0.0.1:8080/healthz
sudo journalctl -u xlate --no-pager -o cat | tail -n 6
```

```text
{"accounts":0,"ok":true,"uptime_sec":4,"version":"0.5.4"}
2026/12/24 18:06:50 xlate 0.5.4 listening on 127.0.0.1:8080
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

The steps from here on use `XL` and `TOK`. In a new shell, run those two `export` lines again.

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
curl -s --retry 10 --retry-connrefused --retry-delay 1 "${XL:?set it as in step 3}/healthz" || echo "no answer, see step 13"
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

xlate does not listen on port 8080 any more, so the later steps have to use the public address, here and in every new shell:

```sh
export XL=https://xlate.example.com
```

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

Without a proxy it is at `https://xlate.example.com/admin/`, for the addresses your firewall lets in. Behind nginx it is on the server's loopback address only. Reach it through SSH from your own machine:

```text
ssh -L 8080:127.0.0.1:8080 you@xlate.example.com
```

Leave that open, browse to `http://localhost:8080/admin/`, and paste the token from `/etc/xlate.env`. It is kept for that browser tab only, and **Sign out** clears the tab of everything it had loaded.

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
| `drop_unmapped` | off | the other side must not see fields you did not map. Turn it on for any side that may `GET` or `DELETE`: a query with a parameter you did not map is then refused, because a filter that is lost on the way asks for more than was meant |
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

The restart matters, because xlate reads the trust store once, at start. With Docker, run `chmod 644 partner-root.crt` first, because a file that xlate's user cannot read is skipped without a word. Then add this line to `run-xlate.sh`, before the one with the image, and create the container again. The public authorities stay trusted:

```text
  -v "$PWD/partner-root.crt":/etc/ssl/certs/partner-root.crt:ro \
```

## 7. Turn on alerts, and test them

Without a webhook the tripwire still locks an account under attack, and nobody is told. xlate posts JSON to one URL:

```json
{"event":"tripwire","account":"acme","count":6,"mode":"lock","action_taken":"ingest locked",
 "lock_sec":900,"top_ips":[{"ip":"203.0.113.9","count":6}],"trip_number":1}
```

(It also carries `instance`, `ts`, `window_sec`, `first_at` and `last_at`.) `action_taken` says what was done, not what was meant to be: in `freeze` mode with a full disk it reads `account could not be disabled; ingest locked instead`. Slack and Teams expect their own message format, so they need a small relay in between.

Add the URL to the `ExecStart` in your drop-in, after a `\` on the line before it, then `daemon-reload` and restart as in step 4. With Docker, add it to `run-xlate.sh` behind the default flags, as step 2 shows, and create the container again:

```text
  -alert-webhook https://ops.example.com/hooks/xlate
```

The signing key is `XLATE_ALERT_SECRET` from `/etc/xlate.env`, or from `xlate.env` with Docker. The receiver should refuse anything it cannot verify:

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
| Activity, status against upstream | the same | a `502` with an upstream status means that the destination answered and the answer was unusable. A `499` means that the caller hung up first: its timeout is shorter than the destination needs |

[![Activity](docs/screenshots/06-activity.png)](docs/screenshots/06-activity.png)

Then give your monitoring something to watch. A process that is up can still be failing, so check for these as well as `/healthz`:

| Watch | Because |
|---|---|
| `GET /healthz` is `200` | the process is up |
| `STATE WRITE FAILED` in the log | an admin change was refused and rolled back: full disk, wrong ownership |
| `AUDIT WRITE FAILED` in the log | traffic is flowing without a record |
| `alert delivery failed` in the log | the tripwire fired and nobody was told |
| `tripwire freeze failed` in the log | an account under attack could not be saved as disabled. It is locked for the time of `-trip-lock` instead |
| `WARNING` in the log, at a start | the trail does not verify, a file could not be locked, alerts are not signed, or an account breaks a rule that is newer than the account |
| `panic serving` in the log | a bug. The request got a `500`. Please report it |
| `admin auth denied` in the log | someone is trying tokens on the control plane |
| `"event":"ingest.error"` in the trail | a destination does not answer, or not usefully. `/healthz` stays `200` and the log says nothing, because xlate itself is fine |
| `"event":"tripwire.trip"` in the trail | an account was attacked. This is for whoever has no webhook |
| free space under `/var/log/xlate` | the trail only grows, see step 10. With Docker it shares the volume with the state file, so a full one also stops changes to accounts |

```sh
sudo journalctl -u xlate --since -1d -o cat | grep -E 'WRITE FAILED|delivery failed|freeze failed|panic serving|auth denied|WARNING' || echo clean
```

With Docker:

```sh
docker logs --since 24h xlate 2>&1 | grep -E 'WRITE FAILED|delivery failed|freeze failed|panic serving|auth denied|WARNING' || echo clean
```

On the first day this shows one `admin auth denied` from `127.0.0.1`: the request without a token in step 3.

Counters, the activity log, lockouts, rate-limit allowances and discovered fields live in memory. A restart clears them. Accounts, tokens and the audit trail survive.

## 9. Back up, and practise the restore

Back up the state file after every change to an account, and at least daily. xlate replaces it in one step, so a plain copy taken while it runs is always complete:

```sh
sudo install -m 0600 /var/lib/xlate/state.json /root/xlate-state-$(date +%F).json
```

With Docker: `docker cp xlate:/var/lib/xlate/state.json ./xlate-$(date +%F).state.json`. If that is in the checkout, keep the end of the name: git and `docker build` leave out what is called `*.state.json`.

For the daily one cron is enough. In `/etc/cron.d/xlate-backup`, where a `%` needs its backslash:

```text
15 3 * * * root install -m 0600 /var/lib/xlate/state.json /root/xlate-state-$(date +\%F).json
```

**Move the copies off the server.** One that is lost with the disk is no backup, and without the state file every account and every token is gone. A copy holds every credential, so encrypt it before it leaves. Keep `/etc/xlate.env` somewhere safe as well, though losing it only costs you a new admin token.

Restoring is worth doing once before you need it. Put the date of the copy you want in the first line:

```sh
B=/root/xlate-state-YYYY-MM-DD.json   # the copy to restore
sudo systemctl stop xlate
sudo install -m 0600 -o xlate -g xlate "$B" /var/lib/xlate/state.json && sudo systemctl start xlate
curl -s --retry 10 --retry-connrefused --retry-delay 1 "${XL:?set it as in step 3}/healthz" || echo "no answer, see step 13"
```

`accounts` should be the number you expect. If the copy is not there, xlate stays down. A start without it could come up with no accounts at all and refuse everyone.

**A restore brings back every token as it was when the copy was made.** One that has been rotated since is valid again, and the new one is not. If you rotated it because it leaked, rotate it again now.

With Docker, do not use `docker cp` to put it back. It writes the file as root, and xlate does not run as root:

```sh
B=xlate-YYYY-MM-DD.state.json   # the copy to restore, in this directory
docker stop xlate
docker run --rm -v xlate-data:/data -v "$PWD":/backup alpine \
  install -m 0600 -o 65532 -g 65532 "/backup/$B" /data/state.json && docker start xlate
```

## 10. Keep the audit trail in hand

The trail is append-only and xlate does not rotate it. A delivered request takes about 390 bytes, so a million requests are about 390 MB. xlate reads the whole file when it starts, to pick up the chain where it ended: a million records add about four seconds.

**Never let logrotate or anything else truncate it.** xlate keeps writing where it was, which leaves a gap of zero bytes and a trail that no longer verifies. It still starts on such a file: it keeps every line it finds, says in the log which one is damaged, and adds its records after them. Renaming it under a running xlate does not work either: xlate goes on writing to the renamed file.

Rotate it with a stop and a start. Record the count and the tail that the verifier prints, because that is what proves later that the archive is whole:

```sh
A=/var/log/xlate/trail-$(date +%F-%H%M%S).jsonl
sudo systemctl stop xlate
sudo -u xlate /usr/local/bin/xlate -verify-audit /var/log/xlate/trail.jsonl
sudo mv -n /var/log/xlate/trail.jsonl "$A"
sudo systemctl start xlate
curl -s --retry 10 --retry-connrefused --retry-delay 1 "${XL:?set it as in step 3}/healthz" || echo "no answer, see step 13"
sudo gzip "$A"
```

```text
audit chain OK: 48213 records, tail 5dc072ac0ffb…
```

The new file starts a new chain. To check an archive, `gunzip` a copy and run the verifier on it. The time in the name keeps a second rotation on the same day from replacing the first archive.

With Docker the archive is made inside the volume and then moved out of it:

```sh
A=trail-$(date +%F-%H%M%S).audit.jsonl
docker stop xlate
docker run --rm -v xlate-data:/var/lib/xlate xlate:0.5.4 -verify-audit /var/lib/xlate/trail.jsonl
docker run --rm -v xlate-data:/data alpine mv -n /data/trail.jsonl "/data/$A"
docker start xlate
docker cp "xlate:/var/lib/xlate/$A" . && docker run --rm -v xlate-data:/data alpine rm "/data/$A"
gzip "$A"
```

Verify on a schedule, not only when you suspect something. Keep the count and the tail it prints, off the host. The chain shows a record that was edited, inserted, reordered, or removed from the start or the middle. It cannot show that the newest records were removed or that the whole file was replaced, but your note can: until you rotate the file, the count never goes down and the tail you wrote down stays in it. The command exits non-zero on failure, so a cron job is enough. It takes about 12 seconds for a million records. On a busy gateway it can catch the last line half written and call it torn. Run it again before you worry.

Someone with write access to the server could rebuild the chain. If that matters to you, ship the file to another machine as it is written, with any log shipper, and compare tails. Run the shipper as root or as `xlate`: xlate sets the file back to mode `0600` at every start.

## 11. Upgrade and roll back

Read [CHANGELOG.md](CHANGELOG.md) first, above all what stands under **Changed**. Build the new version as in step 2 and run this from its checkout. The state file and the old binary are kept under the version they belong to, because together they are your way back:

```sh
V=$(/usr/local/bin/xlate -version | cut -d' ' -f2)   # the version you are leaving
sudo install -m 0600 /var/lib/xlate/state.json "/root/xlate-state-$V.json"
sudo cp /usr/local/bin/xlate "/usr/local/bin/xlate-$V"
sudo install -m 0755 xlate /usr/local/bin/xlate
sudo install -m 0644 deploy/xlate.service /etc/systemd/system/xlate.service
sudo systemctl daemon-reload
sudo systemctl restart xlate
curl -s --retry 10 --retry-connrefused --retry-delay 1 "${XL:?set it as in step 3}/healthz" || echo "no answer, see step 13"
```

`version` in the answer should be the new one. Your own flags are in the drop-in, so the new unit file does not touch them.

A restart finishes the requests in flight first. That can take as long as your largest account timeout plus five seconds, and up to 15 more if an alert is on its way. New requests are refused meanwhile, so choose a quiet moment.

With Docker, change the tag in `run-xlate.sh` and nothing else. The volume carries over. Stop the old container before you start the new one: two on the same volume can damage the trail.

```sh
docker cp xlate:/var/lib/xlate/state.json ./xlate-before-upgrade.state.json
docker build -t xlate:NEW .   # the new version, here and in run-xlate.sh
docker stop xlate && docker rm xlate && sh run-xlate.sh
```

**To roll back, put back the binary and the state file.** An older xlate ignores settings it does not know, and drops them from the file the next time it saves. An account can lose its rate limit, its strict mode and its allowed methods that way, without an error:

```sh
V=0.5.2   # the version to go back to
sudo systemctl stop xlate
sudo install -m 0755 "/usr/local/bin/xlate-$V" /usr/local/bin/xlate &&
  sudo install -m 0600 -o xlate -g xlate "/root/xlate-state-$V.json" /var/lib/xlate/state.json &&
  sudo systemctl start xlate
curl -s --retry 10 --retry-connrefused --retry-delay 1 "${XL:?set it as in step 3}/healthz" || echo "no answer, see step 13"
```

With Docker, run `docker stop xlate && docker rm xlate`, put the state file back with the `alpine` command from step 9, set the old tag in `run-xlate.sh` and run it. The old image is still there unless you removed it.

Changes made to accounts since the upgrade are lost, so make them again. That includes rotated tokens: the old ones are valid again until you rotate them once more. The audit trail stays as it is, and the older version adds to it.

## 12. Rotate credentials

| Credential | How | Effect |
|---|---|---|
| Admin token | new value in `/etc/xlate.env`, restart | every open console returns to the sign-in screen |
| Alert secret | new value in `/etc/xlate.env`, restart | change it at the receiver at the same moment |
| A partner's inbound token | **Rotate** in the account editor | the old one stops **at once**. There is no overlap, so agree on a time. Requests that still come with it get `401`, but they do not count as guesses and cannot lock the account |
| An outbound token the destination gave you | type the new one in the editor, **Save** | the next request uses it |
| An outbound token you chose | **Rotate**, then give the new one to the destination | calls fail until they accept it |

```sh
sudo sed -i "s/^XLATE_ADMIN_TOKEN=.*/XLATE_ADMIN_TOKEN=$(openssl rand -hex 32)/" /etc/xlate.env
sudo systemctl restart xlate
curl -s --retry 10 --retry-connrefused --retry-delay 1 "${XL:?set it as in step 3}/healthz" || echo "no answer, see step 13"
export TOK=$(sudo sed -n 's/^XLATE_ADMIN_TOKEN=//p' /etc/xlate.env)
```

With Docker, `docker restart` keeps the old environment. Edit `xlate.env`, then `docker stop xlate && docker rm xlate && sh run-xlate.sh`.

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
| `state: ... is in use by another xlate`, `audit: ...` the same | a second xlate runs on these files. `pgrep -a xlate` finds it. The lock ends with the process that holds it, so there is nothing to delete |
| `state: open ...: permission denied` | the state file was put back as root, without `-o xlate`, see step 9 |
| `audit: open ...: permission denied` | `/var/log/xlate` does not belong to `xlate`. With Docker, a bind mount that is not owned by `65532` |
| `-audit ... is not a regular file` | a directory, a pipe or a device. To run without a trail, give `-audit ""` |
| `state: parse state ...` | the state file is damaged: not JSON, without a list of accounts, or with one account twice. xlate stops here so that it does not come up empty and refuse everyone. Restore a backup |
| `state: parse state ... from a newer xlate` | a later version wrote the file. Install that one, or go back as step 11 describes |
| `-tls-cert and -tls-key must be set together`, `tls: ...` | a certificate path is missing, wrong or not readable |

### A partner reports an error

Ask for the `code` in the response body, then find the request under **Activity**.

| `code` | Usual cause | Fix |
|---|---|---|
| `auth_invalid` (401) | A's token used on `b2a` or the other way round, or a token rotated since | send them the right one. Six of these in five minutes lock the account |
| `account_locked` (429) | the tripwire fired, for everyone on that account | find the source in the `tripwire.trip` record, stop it, then **Reset tripwire** |
| `account_disabled` (403) | switched off, or frozen by the tripwire. In the second case the list of integrations says **FROZEN** | re-enable the account. That arms its tripwire again |
| `rate_limited` (429) | over the account's own limit | they wait for `Retry-After`, or you raise it |
| `method_not_allowed` (405) | that side may not use the method | allow it on the account |
| `bad_json` (400) | not one JSON object, or not UTF-8 | the message says which |
| `validation_failed` (400) | a header or a query xlate refuses. With **Drop unmapped** on, also a query parameter that no row of the map names | `fields` names it. Correct the spelling, or map it |
| `transform_failed`, `array_invalid` (422) | data that does not fit the map | `fields` names the paths. Nothing was forwarded |
| `no_target` (502) | the receiving side has no `target_url` | set it |
| `upstream_failed` (502) | no answer came from the destination | the **Activity** row has the reason: DNS, timeout, refused connection. After a timeout or a broken connection **the destination may have acted**, so check there before anyone retries without an `Idempotency-Key` |
| `upstream_failed` (502), with `certificate signed by unknown authority` under **Activity** | the destination's certificate is self-signed or from a private authority | install its root certificate and restart, see [step 6](#a-destination-with-its-own-certificate-authority) |
| `upstream_read`, `upstream_oversize`, `upstream_invalid` (502) | it answered, but the answer broke off, was over `-max-body`, or did not fit the map | **the destination may have acted.** Check there before anyone retries |
| the same three with another status, 400 or above | the destination refused the request. The status is its own, and its answer is withheld because it broke off, was too long or does not fit the map | ask the destination what it objects to |
| an HTML page, not JSON | nginx answered, not xlate: a rate limit, a body over `client_max_body_size`, or xlate is down | look in the nginx access log |

### Someone keeps locking an account

Account ids are not secret, and in `lock` mode anyone who knows one can lock that account by sending bad tokens. The trail names the sources:

```sh
sudo grep '"event":"tripwire.trip"' /var/log/xlate/trail.jsonl | tail -n 3
```

Block them at the firewall or in nginx. If they keep moving, run with `-trip-mode alert` for a while: you are still told, and the partner stays connected. You are told once, though: as long as bad tokens keep coming, however slowly, there is no second alert. The tokens xlate generates are 192 random bits, so guessing one is not a realistic threat.

### The audit trail does not verify

Do not edit the file. Copy it first, then read the message:

- `final record is torn`: the power failed, or the verifier caught a line half written. xlate repairs it at the next start.
- `unparseable record`, with zero bytes in the file: something truncated it (step 10). At its next start xlate logs `WARNING: audit: line ... is not a record`, keeps the line and goes on after it.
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
- [ ] a backup was restored once, and the daily ones leave the server
- [ ] monitoring watches `/healthz`, the log lines in step 8, and free disk space

Every month:

- [ ] verify the audit trail, and rotate it if it has grown
- [ ] check that the certificate is renewing
- [ ] read the [releases](https://github.com/dboudreau00/xlate/releases) for a security fix
- [ ] delete or disable accounts nobody uses. Each one is a pair of live credentials
