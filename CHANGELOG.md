# Changelog

Notable changes to xlate, newest first. Dates are release dates. The same notes are on the [Releases](https://github.com/dboudreau00/xlate/releases) page.

## [Unreleased]

### Added

- A license: MIT.

### Changed

- The deployment guide says that the file lock holds between containers on one Docker host. It was not tested before.

## [0.5.4] - 2026-12-31

### Changed

**Before you upgrade.** These can stop a start, or change what your partners see:

- **A word on the command line that is not a flag stops the start**, and so does an empty `-verify-audit`. Go stops reading at such a word, so `-trust-proxy true -state ...` came up without the state file, the trail and the token it had been given. Write `-trust-proxy` or `-trust-proxy=true`. `-verify-audit ""`, which is what a script passes when its variable is not set, started a gateway.
- **A date layout that ends in the offset of a sample value, such as `2006-01-02T15:04:05-05:00`, is refused when an account is saved.** Go reads the `05` as the seconds, so every date was garbled without a warning. Write `-07:00`. A layout with a time but no hour, or with seconds but no minute, is refused as well. An account that already has one keeps working, with a warning at the start, but it cannot be edited until the format is corrected.
- **A time is written in UTC where the layout cannot keep its offset.** A time whose offset has minutes, such as `+05:30`, came back up to 45 minutes off through a layout with room for hours only (`-07`), and one with both an offset and a zone name (`-0700 MST`) could not be read back. It is the same instant.
- **When a destination refuses a request and its answer breaks off or is over `-max-body`, the caller gets the destination's status and `Retry-After`**, with code `upstream_read` or `upstream_oversize`. It was a `502`. **Activity** says why the answer was withheld.
- **A query parameter that reaches below one the target URL fixes is refused**, such as `scope[tenant][0]` for `scope[tenant]`. PHP puts it in the place of the fixed one.
- **An answer in UTF-16, or in brotli that happens to be valid text, counts as one that cannot be read**: a warning, and a refusal under strict transforms.

Also changed:

- `top_ips` in an alert and in `tripwire.trip` are the addresses of the refusals that tripped the wire, and add up to `count` when there are no more than five.
- **Reset tripwire** keeps the number of trips. Only deleting the account or a restart sets it back.
- `GET /api/admin/logs` answers a `limit` over 5000 with 5000 rows. It gave 100.
- `-verify-audit` looks at every field name, and takes a little longer: 3.4 seconds for 200,000 records, where it took 2.85.

### Fixed

- A caller that closes the connection after each request (HTTP/1.0 or `Connection: close`, such as Python's `urllib`) often got a reset connection in place of a refusal that is given before the body is read: `401`, `404`, `405`, or `429` with its `Retry-After`.
- A list wrapped in more than one object (`result.items[].code` for `[].sku`) is unwrapped. The caller got a `502` every time, after the destination had done the work.
- A request that took longer than the drain window of a stop was dropped without an answer or a record. Its caller gets a `502` now, and the trail an `ingest.error` with the kind `stopped`: the destination may have acted on it.
- A state file or trail behind a relative link, in a directory that is itself a link (`current -> releases/N`), was looked for in the wrong place. 0.5.3 came up without accounts there, and its locks were on the wrong files.
- Console: an editor that had been open for a while sent every setting as it was then, so saving a new name gave a partner back a method that had been taken away and lifted a rate limit. It now sends what was changed in it, and asks first when a save would replace a target, a map or a name that somebody else has changed since.
- In mode `freeze` an account stayed open from the trip until the freeze was on disk. It is locked meanwhile.
- Guesses that arrived together were all answered, more than the threshold allows.
- An alert could name addresses that had sent nothing for days, and leave out the attacker.
- An account that an admin had disabled was recorded as frozen by the tripwire. The alert says `account was already disabled` now.
- A lock that had run out was shown as TRIPPED until the next request.
- An answer with two byte order marks, or with white space before one, is translated. It crossed in the destination's field names.
- `-verify-audit` accepted a line with a field added twice or in other letters (`"EVENT"`).
- Refused admin tokens and rate-limited requests whose record could not be written were lost from the count.
- `alert.failed` gave no reason for a status without a name, such as 522.
- No warning for replacing an object that has no value anywhere in it.
- Field discovery counts characters in a name, not bytes, and offers no path longer than a map accepts. Its starter rows can be saved when a field was `null` in one message and an object or a list in another.
- Console: after a refused save, the Integration card offered methods that were not granted.
- Console: **Add pair** in Field discovery put the cursor in the wrong row when there was a blank one, so the other side was typed onto another pair's field name.
- Console: an error stays until the next click, the fields a refused save names are marked, and messages are announced to screen readers. When a proxy sends its login page with a `200`, the console says that the answer did not come from xlate.
- Console: **Activity** shows up to 1000 of the requests held, not 200, and says when more are held. Its account filter knows accounts that were just created or deleted.
- Console: an empty custom date format was shown as `rfc3339`. **Upstream failures** said that answers with a 5xx could not be delivered. A copied curl command broke on a token with an apostrophe. A lane lost the keyboard focus when the dashboard renewed itself.
- `demo/stop` stopped whatever process had the number in an old pid file. The PowerShell demo did not work for a user name with a space.
- The install commands in `deploy/xlate.service` run from the checkout, and `make check` works in a checkout with Windows line ends.
- Documentation: a year of two digits is read back as 1969 to 2068. With drop unmapped, a name below a mapped one (`payment_id.id`) goes with it. The trail has no address of an accepted request, and `-version` and the reason `blocked` were missing.

## [0.5.3] - 2026-12-27

### Added

- xlate holds a lock on its state file and its audit trail. A second copy on the same files refuses to start, on whatever port. Before, it started and the two overwrote each other's accounts and records. The lock is an empty `.lock` file beside each. Leave it there.
- `account.update` on the trail lists the settings that `changed`, by name, and `account.create` and `account.update` say which host each side's traffic goes to. An update that sent the traffic somewhere else looked like one that changed the name.
- An account that the tripwire disabled has `frozen` in its document, so the console and the API still say so after a restart.
- `GET /api/admin/logs` returns `size`, the number of requests the log holds.

### Changed

**Before you upgrade.** These five can change what your partners see, or need something from you:

- **A time without an offset is now written in UTC**, as it has always been read. `2026-08-06T23:30:00-05:00` in the format `datetime` went out as `2026-08-06 23:30:00` and came back five hours off. It goes out as `2026-08-07 04:30:00` now. This concerns the formats `datetime` and `rfc1123` and your own layouts with a time and no offset, when the sender's times are not in UTC. A date alone stays the sender's day. If a destination expects local times, agree on a format with an offset. And a time that a sender marks with the name of a zone, such as `EST`, is no longer read as UTC. It fails, which is a warning or, under strict transforms, a refusal, because the name does not say its offset. `UTC` and `GMT` are read.
- **With drop unmapped on, a GET or DELETE with a parameter that no row maps is refused** with `400 validation_failed`, and the answer names it. The parameter used to be dropped, so `DELETE ?paymentId=1`, one letter off, went out as a DELETE of everything. Look through the activity log for GET and DELETE callers of such accounts, and map what they send.
- **Give a stop 330 seconds**: `TimeoutStopSec` in the unit, `--stop-timeout` with Docker. It was 310. A stop now waits up to 15 seconds for an alert that is on its way. Install the new `deploy/xlate.service`, or change the number in yours.
- **TLS follows the defaults of Go 1.27.** They were those of Go 1.22, whatever built the binary. A destination that offers only 3DES, SHA-1 signatures or an RSA key under 1024 bits can no longer be reached, and xlate's own HTTPS no longer accepts 3DES.
- **xlate refuses to start on a state file it cannot have written**: without a list of accounts, with a `null` entry, with one account id twice, or from a newer version. It used to come up without accounts, or with one of the two. An `-audit` path that is there and is not a regular file is refused as well. To run without a trail, give `-audit ""`.

Also changed:

- A request body that is not UTF-8 is refused with `400 bad_json`. It was forwarded with the bytes in question replaced.
- An answer that looks like JSON and cannot be read, or that is compressed in a way xlate did not ask for, counts as a warning, and under strict transforms it is refused with `502 upstream_invalid`. It used to cross in the destination's field names without a word. `Content-Encoding` is relayed with it.
- When a destination refuses a request and its answer does not fit the map, the caller gets the destination's status and `Retry-After`, with code `upstream_invalid`. It was a `502`, which reads like a reason to try again.
- A redirect from a target that has a query of its own is returned without its body and without the query in its `Location`.
- A query parameter is refused if the destination could take it for one that the target URL fixes, however it is spelled: `tenant.id`, `tenant id` and `tenant_id[]` for `tenant_id`, or `scope` for `scope[tenant]`. PHP replaces the fixed one with any of these.
- Dates: `null` crosses as `null`, without a warning and under strict transforms too. A year outside 1 to 9999 fails. A 12-hour format without AM or PM is refused when an account is saved. One that is already stored keeps working, with a warning at the start, but the account cannot be edited until the format is corrected.
- A value that cannot be put where the map wants it goes back unconverted. If another row has delivered a value to the same place, that one stays. Which of the two won used to depend on the order of the rows. A GET or DELETE is refused with `422 transform_failed` instead.
- At most four messages of 64 KiB or more are translated at a time, and 32 smaller ones. Others wait. A hundred 2 MiB messages at once took 3.7 to 7.5 GB, and now take up to 1.9 GB, or 1.1 GB with `GOMEMLIMIT=1GiB` in the environment.
- Enabling a frozen account arms its tripwire again. It took a reset as well, and without one the account was not watched any more.
- A request with the token from before the last rotation is refused and recorded, but does not count for the tripwire. Rotating a token in use locked the account, for the other side too.
- `admin.denied` is recorded per address, at most once every 10 seconds each, and `suppressed` counts what was held back for it. Counts of addresses that have gone quiet are written together, in one record with their `top_ips`. One window for everybody let one address guess behind another's back.
- A caller that hangs up while its request is with the destination shows as `499` in the activity log and as `ingest.error` with `caller_gone` on the trail. It was counted as a failure of the destination.
- The console asks for the server's state every 10 seconds, and says so when the server has gone or runs another version.
- `Content-Security-Policy` for the console allows its one script by hash. It allowed any inline script.
- A request with more than 500 header values is refused with `431`, which is the default of Go 1.27.
- Limits on names and paths count characters. They counted bytes, so a name in Chinese got a third of the length.
- Go 1.27.5 is pinned, in `go.mod` and in the Dockerfile's build image. With `GOTOOLCHAIN=local`, building needs Go 1.27. Everywhere else an older Go still fetches the pinned one.

### Fixed

- One write could reach the destination many times. With an `Idempotency-Key`, Go's HTTP client repeated a request by itself whenever a reused connection broke, once for each idle connection, and there was one record of it. A destination that reset an HTTP/2 stream with `PROTOCOL_ERROR` got the same request again without a pause until the account's timeout, 2,000 times in three seconds, with or without a key. Go 1.27 does not do that any more. A POST, PUT, PATCH or DELETE goes out once now, unless the destination says that it did not process it.
- When the other end of an HTTP/2 connection vanished without a word, every request to that destination failed for about 15 minutes. The connection is given up after 30 seconds without a sign of life.
- Opening a damaged audit trail could erase evidence. A damaged line over 4 KB behind the last good record was taken for one that a crash had cut short. The next start removed it, and what was left verified as OK. One over 1 MiB, which is what a truncation leaves behind, kept xlate from starting at all. Every complete line is kept now, and the log says which one is damaged.
- What a destination sends out of turn, such as a body after a `204`, was written to the process log with its first bytes. Broken status lines and `Location` headers were quoted in the activity log and on the trail. Neither happens any more. The path or query of a webhook URL could get into the log too, if it was written in a way Go changes.
- Under `freeze`, an account that could not be saved as disabled stayed open while the alert said that it was closed. It is locked in memory, and the alert says what was done.
- With many connections at once, more bad tokens were answered than the tripwire allows, because each was counted only after its record was on disk.
- An alert that was on its way when xlate stopped was lost without a record.
- `422 array_invalid` could name the other side's fields when a list was unwrapped. It names the sender's.
- No warning any more for "overwriting" the empty object that the map itself left behind.
- An account deleted while a request to it was under way came back in the dashboard's counters, and the next account of that name began with its refusals.
- A request that began before a discovery window was extended ended it when it finished. One that began before the window was closed left the partner's field names behind.
- In field discovery, a path that was first seen in a form no map can reach stayed "not mappable" after it had come in one that can.
- If `-state` is a symbolic link, a save replaced the link and left the file behind it as it was. A temporary file left by a crash passed its mode on to the state file.
- An address whose `admin.access` record could not be written left none for ten minutes.
- Validation errors count rows as the client sent them, blank ones included. The control characters beyond ASCII, and marks that reverse the order of text, are kept out of the log and the trail.
- Console: **Sign out** left every credential that had been loaded in the page, in reach of the keyboard. The page is loaded anew.
- Console: a late answer could show one account's token, dry run or discovered fields in another, and what was typed while a save was under way was lost. The dry run started with the payload of the last account.
- Console: `1e3` in a number field was saved as 1, and `60-0` took the rate limit away. The dry run rounded numbers beyond 2^53. **Hide** stayed on a token that was masked. The number of requests in the log was always given as 500. Signing in while the server was away, and opening an account that was gone, said nothing. The rows of the Integrations list could not be opened from the keyboard.
- DEPLOYMENT.md, replayed as a year of operation: running the upgrade block twice destroyed the way back, a second rotation on one day replaced the first archive, and the restore pointed at today's backup. With Docker, the monitoring command always said `clean`, alerts were not signed, and rotation, rollback and upgrade had no commands.
- The tutorial test compared the server with copies in the test, never with the tutorial. It reads the commands and the answers from `TUTORIAL.md` now. One answer there was wrong.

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
