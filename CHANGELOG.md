# Changelog

Notable changes to xlate, newest first. Dates are release dates. The same notes are on the [Releases](https://github.com/dboudreau00/xlate/releases) page.

## [Unreleased]

## [0.5.2] - 2026-12-24

### Added

- `admin.access` on the audit trail: the admin token was accepted from this address, one record per address and 10 minutes. Reading every credential used to leave no record.
- DEPLOYMENT.md covers a destination with a private certificate authority, a hardened `docker run`, the tokens a restore brings back, and what it takes to build.

### Changed

- An answer that is one JSON object is translated whatever its `Content-Type` says. Without a JSON label it used to reach the caller in the destination's own field names. Under strict transforms such an answer can now be refused with `502 upstream_invalid`. A byte order mark in front of the JSON no longer stops the translation. A body with bytes that are not UTF-8 is relayed as it came, where translating used to replace them.
- A `PUT` that leaves out `drop_unmapped` keeps the stored value, like the other settings. It used to turn the setting off, and unmapped fields reached the other side again. Send `false` to turn it off.
- A request may carry 64 KiB of request line and headers. It was 1 MiB.
- `-max-body` must be between 1024 bytes and 1 GiB. Near the largest number the flag takes, every answer was relayed empty.
- Admin API responses carry `Cache-Control: no-store`.
- CI also vets the end-to-end and tutorial tests, and replays the tutorial.

### Fixed

- The activity log kept the account id and direction of every request as sent, before authentication. 200 requests with long ids held 169 MB. Both are cut short now.
- A client that stopped reading a response held its connection and handler for ever, and needed no credential to do it. It is cut off after 60 seconds, over HTTP/1.1 and HTTP/2.
- Connections are reused with several busy destinations too. A limit of 100 idle connections across all of them brought back the reconnecting that 0.5.1 fixed for one.
- What field discovery recorded is forgotten when the window runs out, not only when it is closed. It stayed listed until then. The copies on the account's activity rows go at the same moment. They used to stay until newer requests pushed them out, and a request that finished later put them back.
- A state file or audit trail that group or others can access, as a restored copy can be, is set to `0600` when it is opened, and the log says so. A log shipper that reads the trail through its group has to run as root or as xlate's user.
- A query parameter whose name is not valid UTF-8 is refused with `400 validation_failed`. `%FF` was taken for a top-level array.
- The docs said that the audit chain catches truncation. It cannot show that the newest records were removed, and they now say so and what to do about it.
- The README said that every route answers with the JSON envelope. It lists the two answers that do not.
- Tests now cover the other side's token, a disabled account, a discovery window that has run out and the audit trail's file mode. Removing any of these protections passed the unit tests.

## [0.5.1] - 2026-12-24

### Added

- Field maps can address a body that is itself a JSON array. A path that starts with `[]` (`[].sku`) maps the elements, in a POST, PUT or PATCH body and in any answer. It applies only where a row addresses the top level: without one, a bare request body is still `400 bad_json` and a bare answer is still relayed raw.
- [DEPLOYMENT.md](DEPLOYMENT.md): a full guide from an empty server to TLS, the first integration, alerts, backups, audit-trail rotation, upgrades, rollback and troubleshooting.

### Changed

- **xlate refuses to start on the placeholder admin token or alert secret from `deploy/xlate.env.example`.** They are published and passed every other rule. If you run on them, set your own before you upgrade.
- `-alert-webhook` must be an absolute `http(s)` URL, or startup fails. A URL without a scheme used to surface as `alert.failed` during the first real attack.
- `discover_until` in an account document is ignored. The discovery window has its own route.
- A change that could not be saved answers `500 internal` and is logged as `STATE WRITE FAILED`. It was a `400` that quoted a path on the host, and the server logged nothing.
- Go 1.26.12 is pinned, in `go.mod` and in the Dockerfile's build image. It clears GO-2026-7049, GO-2026-7051 and GO-2026-7052 in net/http. (1.26.11 had cleared GO-2026-6859.)

### Fixed

- Connections to a destination are reused under concurrent traffic. Only two were kept before (Go's default), so most requests opened a new one and threw it away. On Windows, load tests with 128 callers ran the host out of ports, forwards failed, and in some runs the process was killed at Go's limit of 10,000 threads, nearly all of them closing sockets. Linux showed neither.
- Opening or closing field discovery wrote back the whole account as loaded a moment earlier, so a token rotated at the same time was undone and the retired one worked again.
- Saving an account in the console sent back the inbound tokens, outbound tokens and enabled flag it had loaded. An editor left open could revive a rotated token or re-enable an account the tripwire had frozen. It now sends them only if they were changed.
- In the console, tabbing into an outbound token field and typing added to the old token instead of replacing it.
- Saving an account could close a discovery window opened since the editor loaded, or reopen one that had been stopped, with nothing on the audit trail.
- A second xlate started on the same port and files wrote into the running instance's audit trail before it failed, and the trail stopped verifying. It now stops before opening either file, and so does a start with a certificate that cannot be loaded.
- With `-trust-proxy`, an oversized `X-Forwarded-For` could write an audit record too long to read back, and xlate would not start again. Only an IP address is accepted now.
- An answer that was cut off, was over `-max-body` or had no final status left no audit record, though the destination had received the request. It is an `ingest.error` now. A status below 100 also panicked the handler.
- A trail whose last record had lost its newline stopped verifying after the next start. The newline is put back.
- `-verify-audit` accepted extra text or unknown fields on a record's line.
- Field discovery offered names that contain a dot, or were shortened for display, as mappable. No row could match them.
- The documented Docker command generated an admin token without showing it, and the systemd steps never installed the unit.

## [0.5.0] - 2026-11-02

### Added

- GET, PUT, PATCH and DELETE on the data plane. Each side lists the methods it may send (`inbound_methods`, POST only by default) and the same method is replayed to the other side. GET and DELETE carry the translated query string and refuse a body. A method that is not on the list gets a 405 before the tripwire and authentication.
- Array addressing in field maps: `lines[].sku` to `items[].product_code`, both ways and on the return leg, up to 1,000 elements per addressed array. A malformed array is refused (422 `array_invalid` on a request, 502 `upstream_invalid` on a response) instead of being passed through.
- Per-account strict transform mode (`strict_transforms`): a failed transform refuses the message instead of passing the value through.
- Per-account rate limit (`rate_limit_per_min`): a token bucket per side, applied after authentication. Over the limit is a 429 `rate_limited`.

### Changed

- Redesigned console: the integration topology is drawn both ways with per-direction counts, plus node vitals and a rollup.
- Audit fsyncs are group-committed. In the README's benchmark, 16 concurrent refused requests went from about 750 to about 4,000 req/s.
- Go 1.26.10 is pinned. CI actions, tool installs and Docker bases are pinned by SHA, version or digest.

### Fixed

- Tripwire freeze mode wrote back the account as the request had loaded it. If an admin had rotated a token in the meantime, that restored the retired token and reverted other edits. Freeze now sets only the enabled flag. Found in an independent review.
- A query string appended to a failed forward no longer reaches the activity log or the audit trail.

## [0.4.1] - 2026-10-19

### Changed

- A pinned admin token (`-admin-token` or `XLATE_ADMIN_TOKEN`) must be 16 to 512 printable ASCII characters, or startup fails. Generated tokens are unaffected.
- Requests have a 30 second read timeout. A client that declares a body and stalls no longer holds a connection.
- The alert webhook no longer follows redirects. A 3xx counts as a failed delivery, so `X-Xlate-Signature` and the alert body never reach a `Location` target.
- Go 1.26.9 is pinned. It clears nine standard-library advisories that govulncheck reported on 1.26.7 (net/http, net/textproto, crypto/tls).

### Fixed

- Errors from failed forwards are redacted to `scheme://host` in the activity log and the audit trail, so a credential in a target URL's query string is not recorded.
- The request path is neutralised in admin-denied and panic log lines, so `%0a` cannot forge a log line.
- The admin console sends `frame-ancestors 'none'` and `X-Frame-Options: DENY`.
- The README documents that the forwarding client honours `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY`.

## [0.4.0] - 2026-08-27

First public release.
