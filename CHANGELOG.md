# Changelog

This file starts at 0.1.13; this repository's history begins at 0.1.16.

## 0.1.25 — 2026-12-15

The housekeeping release. Twenty-five pull requests since 0.1.24: five you can see in the admin
pages, two that raise the Go toolchain for security advisories, one that rewrites the documentation
on spending budgets, and seventeen that are dependency bumps, test tooling and repository upkeep.
Nothing changes in how zaps are received or payments are made.

The reason to cut it now is Go 1.27.5. The 0.1.24 images were built with Go 1.27.3, and seven
standard-library advisories reachable from this app have been fixed since; six of them arrived
together with Go 1.27.5 and turned the gate red for every pull request on 14 Dec.

Three of the five visible fixes came from outside contributors, the first this project has had.
Thank you Mekdou23, enidchen0125 and bfs2021.

### Changed

- **Built with Go 1.27.5.** It fixes GO-2026-7037, -7038, -7039, -7049, -7051 and -7052 (HTTP,
  multipart forms, JSON decoding and IDNA handling in the standard library), all reported reachable
  by govulncheck at 1.27.4, and 1.27.4 before it fixed GO-2026-6859, an HTTP/1 server crash.
  `golang.org/x/net` moves to 0.64.0 because GO-2026-7051 lives in its copy of the code too. The
  toolchain floor and the base-image digests moved together, as the gate requires.
- **Amounts read as whole sats.** A balance of 2000 sats is shown as `2000`, not `2000.000`. A
  millisat remainder is still shown when there is one (`1.5`), with nothing rounded away. (#115,
  Mekdou23)
- **The guard speaks sats too.** Its cap changes and spend refusals used to quote raw millisats
  beside pages that showed sats. They now read the same way as the pages, and the spending window
  is "24 hours" where it used to be "24h0m0s". (#119)
- **Spending budgets are per connection, and the documentation now says so.** Every wallet app you
  pair has its own daily budget and its own per-payment cap. The store description, the README and
  a new section in `OPERATING.md` explain this and how the limits stack: three apps with a
  100,000 sat budget each still cannot spend more than the guard's 24-hour limit between them. The
  *No limits* box on the Connections page no longer claims to ignore the two fields beside it; a
  typed limit with the box ticked is refused, which is what the app already did. (#117)
- Dependency bumps proposed by Dependabot and gated before merge: `google.golang.org/grpc` 1.86.0
  (its transport error tables re-read against the payment path's list at 1.85.1 and at 1.86.0,
  unchanged), `modernc.org/sqlite` 1.64.0, `github.com/coder/websocket` 1.8.16,
  `golang.org/x/crypto` 0.61.0 and `golang.org/x/mod` 0.44.0; the golang and distroless base images
  refreshed by digest; the CI actions to their current patch releases.

### Fixed

- **Wide tables no longer push the page sideways.** The Security page overflowed on a narrow screen
  (#112, enidchen0125), and a 64-character payment hash made the Wallet page 937 px wide on a
  390 px phone. Every table now scrolls inside its own wrapper and the page stays put, and on a
  wide screen the rows use the full column. (#116, Mekdou23)
- **The sign-in page answers `HEAD`.** An uptime monitor pointed at `/login` sends `HEAD`, got a
  405, and reported a running app as down. (#123, bfs2021) Point a monitor at `/health` all the
  same; it is public and it is what the app offers for the purpose.
- `regtest/cap.sh` decided which limit had refused a payment by reading the guard's sentence, so the
  wording change above broke it. It now reads the guard's own numbers, and a test ties the one
  phrase it still needs to the guard's code.

Nothing to do on upgrade. No migration; schema stays 15. No new environment line.

## 0.1.24 — 2026-11-05

The preimage release. Nine pull requests since 0.1.23: one user-visible, one a security floor, seven
dependency bumps. A received zap's preimage — the node's own proof of payment, which every zap
receipt already publishes — was being withheld from the wallet that asked for it: `list_transactions`
answered `"preimage": ""` on every incoming row, and `lookup_invoice` never sent the field at all.
Reported from the Amethyst side on 5 Nov, where received zaps showed no proof while sent ones did.
The withholding was deliberate and the ledger held the preimage the whole time; the rule that scoped
it to the paying connection could never be satisfied by an incoming row, which carries no connection.
The rest is the toolchain: Go 1.27.3 for an advisory reachable from both binaries, and the bumps
gated since the last cut.

### Changed

- **Received payments carry their preimage.** `list_transactions` reveals the preimage on every
  incoming row to any connection with `history`, since it is the node's own proof and public on every
  zap receipt; an outgoing row's preimage is still revealed only to the connection that paid it.
  `lookup_invoice` carries the preimage and `settled_at` once the invoice settles. When a preimage is
  withheld the key is now absent rather than an empty string, so a client no longer has to tell
  not-settled from not-mine from this-field-is-new by reading `""`. Proved on regtest: a zap received
  over a real relay answers both methods with the preimage the node settled on.
- **Built with Go 1.27.3**, which fixes GO-2026-6809 — crypto/x509's intermediate-certificate
  denylist — reachable from the server and the guard at 1.27.2, the Go that 0.1.23 shipped. The
  toolchain floor and the base-image digests moved together, as the gate requires.
- Dependency bumps proposed by Dependabot and gated before merge: `google.golang.org/grpc` 1.85.0
  (its transport error tables re-read against the payment path's list — unchanged),
  `modernc.org/sqlite` 1.61.0 (SQLite 3.54.1); the golang and distroless base images refreshed by
  digest; the CI actions to their current patch releases.

### Fixed

- `lookup_invoice` reported `settled_at` as the year 1 (`-62135596800`, the zero time serialised)
  on every settled invoice. Found by the regtest check written for the preimage fix, on its first run.

### Accepted, written into the design

- An incoming payment's preimage is revealed to every pairing with `history`; an outgoing one only
  to the connection that paid it, the ruling from the d24.16 review, kept. Withheld is an absent
  key, never `""`.

Nothing to do on upgrade. No migration; schema stays 15. No new environment line.

## 0.1.23 — 2026-10-15

The rotation-and-refusal release. Twelve pull requests since 0.1.22, six of them user-visible, in
three threads. The first is what the app does when the node stops accepting a credential: the
regtest proof written for the first of them showed that the guard's rotation recovery — §6's
unattended repair, in the design since August — had never been reachable on a real box, because
LND answers a rejected macaroon with a gRPC code the guard was not listening for. The second is
what the app does when the node refuses a payment without starting it: on 17 Sep a zap to the
operator's own note, from a wallet paired to his own node, held sending off for 22 hours on the
reference box, and the messages that should have led him to the remedy said the opposite. The
third is the toolchain: Go 1.27.2 shipped between the second release candidate and its trip, and
that candidate's images carried twelve reachable advisories, so a third one is what went to the
box. Tripped
on the reference box as `0.1.23-rc3` on 14 Oct: an in-place update served from the box's own
store, down for **18 s**; both deployed binaries read `go1.27.2`; a Lightning app restart during
which the server observed four refusals and never called them a rotation; the self-zap repeated on
the fixed build and refused in one sentence, with the next payment settling; every operator remedy
clicked once; ten idle minutes with nothing above INFO.

### Changed

- **A wrong `admin.macaroon` mounted into the guard is a diagnosis, not a crash loop.** The guard
  records its rotation exit — when, and a hash of the file it exited over — and does not exit a
  second time over the same bytes. It stays up, the Security page gains the row *Your node
  accepts the admin macaroon mounted into the guard*, and the Node page says why the guard cannot
  reach the node: mount the node's current admin macaroon, then restart the guard. Different
  bytes, or any call the node accepts, clear the memory. Re-link is not blocked by the row; a
  click costs a refused call and creates no key.
- **The guard's rotation detection now matches what LND actually answers.** LND refuses a
  macaroon it will not accept with gRPC code `Unknown` — the same code it gives a node that is
  still starting or whose wallet is locked. So the guard first asks the node's macaroon-free
  State service which stage it is in, counts nothing unless the node reports itself active, and
  only then probes with a call whose handler cannot fail. A locked wallet, a starting node or a
  chain backend that is down are never read as a rotation. Before this, the exit that repairs a
  rotation could not fire on a real node at all.
- **The Node page names the node's stage.** *LND reachable from the guard — no — the node's
  wallet is locked* (or *is still starting*, or *has no wallet yet*), from the node's own answer.
  While the guard is holding its exit over a wrong file and the node is not accepting calls, the
  Security row reads *not checked* and says which, rather than claiming a rejection it cannot
  currently observe.
- **"Re-link needed" now fires on a real rotation.** The server's operator-facing state keyed on
  the same narrow code and never fired either; it recovered — the re-bake was already broad — but
  the page said *connecting* and the log said *re-bake in case the credential is stale* for as
  long as the repair took. It now asks the node's stage the same way, and records re-link only on
  the **second** refusal in a row from a node that reports itself active: LND has no stopping
  stage and closes its macaroon store before its gRPC server, so a single refusal is also what a
  Lightning app restart looks like. The confirming attempt waits one second, not the grown
  backoff, so a rotation is announced about a second later than it is observed.
- **The Security page says which kind of payment hold is stopping sending**: one that clears
  itself when the node answers, or one only you can settle on the Wallet page, instead of leaving
  you to work that out from the log.
- **Built with Go 1.27.2**, which carries the fixes for twelve standard-library advisories
  govulncheck reported reachable from the server and the guard at 1.27.1 — `html/template`, the
  HTTP/1 and HTTP/2 server and client, MIME header parsing, TLS. `golang.org/x/net` moves to
  0.60.0 for the five that live in its HTTP/2 copy too. The toolchain floor and the base-image
  digests moved together, as the gate requires, and staticcheck to 2026.2.2, the first release
  that reads the new Go's export data.
- Dependency bumps proposed by Dependabot and gated before merge: `google.golang.org/grpc`
  1.84.0 (its transport error tables re-read against the payment path's list — unchanged),
  `modernc.org/sqlite` 1.60.1, `golang.org/x/crypto` 0.58.0, `golang.org/x/mod` 0.42.0; the
  golang and alpine base images refreshed by digest; the CI actions to their current patch
  releases.

### Fixed

- **Zapping your own note no longer disables sending.** The app now refuses to pay an invoice
  addressed to its own node, and tells the client why. A payment the node rejects without ever
  starting it is recognised as never sent, so it no longer holds the spending ceiling
  indefinitely — the reservation is cleared by the next reconciliation pass instead of waiting for
  the operator, and the paying app gets its budget back and an honest answer rather than "this may
  still be in flight". The Wallet page's *It failed* button no longer lands on a "page not found",
  and the messages about a held payment now say whether it clears itself and where to act on it if
  it does not.
- `rotation.sh` had passed since August for the wrong reason: on macOS the deleted host file
  reads as absent inside the container, so the guard was rejecting its own credential read and
  LND was never asked. The script says so now, and a new `wrongmount.sh` proves the readable-
  stale-bytes case, which is what a real box has.

### Accepted, written into the design

- Two refusals LND makes after its macaroon check read as a credential rejection and are
  indistinguishable from one on the wire: a stalled or missing read-only middleware, and an
  invoice the node cannot convert before it sends any. Each can cost the guard one exit and a
  hold, and the server a "re-link" it does not need; both are bounded, both clear on the first
  accepted call, and telling them apart would need matching LND's error messages, which the
  design refuses.
- A two-step rotation — the node replacing `admin.macaroon` with a new file after the guard's
  restart has re-resolved the old one — leaves the guard held until an operator restarts it.
- A payment whose stream ended from underneath — the caller's cancel or deadline, or the
  connection dropping — is not asked about at the node, because LND persists a payment before
  attempting it and does not stop when the client leaves; those keep the conservative "outcome
  unknown" path. An error the transport does not recognise surfaces with the same code LND uses
  for its refusals, and no rule over codes can tell those apart; the tables this rests on are
  re-read whenever `go.mod` moves grpc.

Nothing to do on upgrade. No migration; schema stays 15. No new environment line.

## 0.1.22 — 2026-09-16

The safety-and-observability release. A paired wallet can no longer flood the node with NWC
requests; the Security page says **as of when** each verdict was true and no longer calls a check
it could not run a failure; the receive credential gets the same four checks the spend one has;
and one grep on a payment hash now reconstructs a zap end to end. Twenty-seven pull requests since
0.1.21, the largest cut this project has made, most of them checks on the checks. Tripped on the
reference box as `0.1.22-rc1` on 16 Sep: an in-place update served from the box's own store,
down for **20 s**, every one of the 19 Security rows `pass`, a zap's receipt to five of five
relays in **887 ms**, and the sign-out round trip performed at last.

### Changed

- **Each wallet connection is rate-limited.** A pairing that sends NIP-47 requests faster than
  the bucket refills gets `RATE_LIMITED`, the error §8 always defined and nothing emitted.
  Before this, a paired client had an unbounded path into the node's invoice database and the
  SD card. Ordinary use never reaches the limit; a burst is refused per connection, so one
  misbehaving wallet cannot starve another. `make_invoice` is also bounded by the same ceiling
  the lightning address advertises.
- **The Security page's verdicts say when they were true, and "not checked" is its own answer.**
  The reconciliation row reads "within the node's balance, as of 08:12" only after a check that
  ran and succeeded; before the first check, or after one that failed, it says so and names the
  verdict that still stands. Every row the guard answers — root keys, address locks, expiry —
  reads **not checked** when the guard did not answer or the node could not be asked, in its own
  cell, rather than FAIL. Not-checked rows never appear in the degraded banner and never block
  sending: the row that knows *why* (node linked, guard reachable) is the one that fails.
- **The receive credential now has the four checks the spend credential had**: caveats present,
  locked to this container, not expired, root key still listed by the node. They report; they
  block nothing, because receiving is the app's reason to exist.
- **Sign out.** The header carries a "Sign out everywhere" button when you are signed in. It ends
  every session, which is what the endpoint always did; there was simply nothing on a page that
  reached it.
- **The Node page's "LND reachable from the server" line** is a real probe of the server's own
  credential against the node, at most once a minute, with the time of the answer — so a server
  whose own address lock is wrong is visible before a payment is due, not at it.
- **The authorisation notice on the Sending page is styled** as a raised panel, so the sentence
  telling you where the confirmation code went stops reading as body text.

### Fixed

- **An answered NWC request logs its publish leg, and a payment's is at the default level.** One
  line, written only when a publish actually began: how long the handling took, how long the
  publish took, how many relays, how many accepted. Silent responses are no longer
  indistinguishable from slow ones. For `pay_invoice` it is INFO — the rc1 trip found a wallet's
  "did not respond within 60 seconds" leaving nothing in the journal at `log_level=info` — and it
  stays DEBUG for the reads a wallet polls with.
- **A guard-side race in redeeming a confirmation code.** The grant was judged from a state
  loaded before the store's lock was taken, so a code entered at exactly the wrong moment could
  be judged against a stale grant. Redeem now judges under the lock, and the live grant has one
  writer that always audits.
- **Four first-start log lines claimed more than the code knew.** "baking the receive macaroon"
  fired before the attempt and read like success in a failing loop; the invoice stream WARNed
  "reconnecting" on every first start; "lnd rejected our macaroon; re-link needed" fired for a
  node that was merely booting; the guard's startup line promised the server would ask again.
  Each now says what is actually happening. No behaviour change.
- **Which IP lock wins is pinned.** `SERVER_IP` over `NETWORK_CIDR`, as the docs said and nothing
  asserted, with a test over the four combinations and both credentials.
- **An unreadable `admin.macaroon` names its owner** on the startup check, with the exact
  `RUN_AS_UID`/`RUN_AS_GID` to set — on a stock node it is that file (0640), not the
  certificate, that fails.
- **One grep on the payment hash reconstructs a zap**: the invoice minted, settled, the receipt
  published, and — found missing on the rc1 trip — the relays chosen for that publish and the
  per-relay outcome of a slow or partial one. The public callback's own lines carry a request id
  as well, so the gate's refusals can be told apart from one another.

### Added

- **A `.rootkey` sidecar beside each baked credential**, written before the macaroon, naming the
  root key it was baked under — the guard cannot read that id back out of a macaroon. With it, the
  guard sweeps root keys that no credential names, unattended and provably: a credential with no
  sidecar stops the sweep entirely, a bake narrows its own sweep to the key it superseded, and the
  kill switch spares only the receive sidecar. Existing installs have no sidecars, so **the sweep
  does nothing until each credential is next re-baked** — at age five days of a seven-day life,
  the receive one first and the spend one an hour later.
- **The README carries the mark and an OpenSSF Scorecard badge**; the repository has a social
  preview. No effect on the app.

### Gate and lint controls

None of these change behaviour. Each is a check on the checks:

- `staticcheck` in the gate, pinned; Dependabot for Go, actions and base images; OpenSSF
  Scorecard weekly and on push, results published (7.4); `govulncheck` over the regtest tool
  modules; every workflow write grant on a per-job allowlist; every action pinned by commit.
- `FuzzHandle` drives the NWC request path past the proof — request JSON, tag structure, sealing —
  and `make fuzz` enumerates every target rather than naming them.
- The three deployment lints read one parsed compose, not its text: proxy checks read settings,
  a mount-source parser replaces three regexes, every image variable's default is executed, and
  the regtest pins are re-proved from empty volumes per bump.
- `internal/arch`: three rules read code rather than prose (the bounded set, template routes,
  preimage reveals); the class rule reads `{{define}}` bodies; the guard's grant has one writer,
  no audit under the state lock, and the grant is judged under it.

### Upgrading

**Nothing to do, on umbrelOS or plain Docker.** No migration (schema stays 15), no new setting,
no compose change beyond comments, no key baked or revoked by the update. An in-place update
recreates both containers; the rc1 trip measured **20 s** down and 25 s to openable. The rate
limit needs no configuration. The `.rootkey` sidecars appear at each credential's next re-bake,
not at the update; nothing is swept until then.

## 0.1.21 — 2026-09-12

The release that makes BrollyZapper deployable on plain Docker beside any LND, not only as an
Umbrel app: a `deploy/` template with its own lint, a DEPLOYING procedure that was walked on a
real node, and the one binary change that path needed — the admin password. Tripped on the
reference box as `0.1.21-rc1` twice on 12 Sep: an in-place Umbrel update where every operator
surface read verbatim as it did on 0.1.20 and a real zap published its receipt to five of five
relays in **999 ms**; and an A/B on a plain-Docker install beside that same Umbrel, where the
only thing swapped between the two readings was the image digests.

### Changed

- **The admin password is now required, and off Umbrel it is yours to change.** Set
  `ADMIN_PASSWORD` (at least 12 characters) before the first start — the server refuses to start
  without it, rather than inventing one and showing it on a page behind the login it would have
  opened. Once you are in, **Settings** offers a password change on any deployment the platform
  does not manage; umbrelOS installs are unaffected in every respect, including the password
  they already have. Existing plain-Docker installs that already set `ADMIN_PASSWORD` need no
  action. *(Breaking for a plain-Docker install that relied on the invented password.)*

### Fixed

- **Two failures a plain-Docker install hits now say what to do.** If LND's certificate does not
  name the address the app dials, the guard says so before it connects and names the exact
  `lnd.conf` edit, instead of a TLS handshake message at the first request. And if your node is
  refusing the credential for the address it sees, the Node page says that — with the address it
  is locked to — instead of reporting a rotation and offering a Re-link button that cannot help.
  umbrelOS installs are unaffected: both conditions need a deployment the platform does not
  produce, and the pages and logs of a healthy install are unchanged.
- **Asking for a second confirmation code now records what happened to the first.** If you ask
  for a code and then ask again before using it, the security trail says the earlier one was
  superseded, instead of simply ending at the request. Nothing about the ceremony itself
  changes: the newest code is still the only one that works.
- **A wallet connection missing half its key pair is refused by name** instead of stored as a
  pairing that could never sign a response. Unreachable from the pages; closes the hand-crafted
  case. Underneath, the payment preimage is typed as a secret from the node to the receipt, so
  it cannot reach a log or an error by accident — no visible change.

### Added

- **`deploy/`: a plain-Docker Compose template** for running beside an existing LND on the same
  host, with an `.env.example` that shows every setting and a lint that keeps the template equal
  to the Umbrel package where it must be and different only where it should be.
- **`DEPLOYING.md` §Running outside Umbrel is a procedure**, walked against a real node: the
  two snags a first start meets (the certificate name, the file ownership) with their fixes, what
  is not supported and why, and how to test beside an Umbrel install without touching its node.

### Documentation

- One root file per reader: `README`, `DEPLOYING`, `OPERATING`, `CONTRIBUTING`. `MANUAL.html`
  is retired; the settings are stated once, in `OPERATING.md`.

### Lint controls

None of these change behaviour. Each is a check that turned out to be satisfiable by prose — a
comment, a folded line, a word in the wrong place — and now reads the thing it checks:

- `umbrel/`: the package lint reads `exports.sh` as assignments rather than text — the
  session-secret and static-IP checks could previously be satisfied by a comment — and ties it
  to the compose that consumes it: the static address is checked at both ends, `exports.sh` must
  export exactly what the compose needs, and the generic-settings contract is derived from
  `internal/config` rather than hand-kept.
- `deploy/`: the env-name lint checks assignments rather than prose, reads both interpolation
  spellings off the parsed compose, and the template says what the spend caps cost and that
  `NETWORK_CIDR` is inert while `SERVER_IP` is set.
- `regtest/`: the lints read the compose they parse rather than its text; the image control
  counts parsed services rather than the word `image:`, and the digest rule requires a real
  digest and a version tag.

### Upgrading

**On umbrelOS, nothing to do.** No migration (schema stays 15), no setting changes, no key baked
or revoked by the update, and the Settings page still says the password is managed by Umbrel.
An in-place update recreates both containers; about 40 s with the app down.

**On plain Docker, `ADMIN_PASSWORD` must be set** (12 characters or more) before the update
starts the new server, or it refuses to start and says so. An install that already set it needs
nothing else.

## 0.1.20 — 2026-09-08

Mostly what an operator sees when a limit change is refused, plus three corrections in the
zap-receipt publish path that were found by review after 0.1.19 shipped. Tripped twice on the
reference box as `0.1.20-rc1` and `0.1.20-rc2`: everything under **Fixed** that touches the
Sending page was confirmed there, and the first real zap through rc2 published its receipt to
five of five relays in **924 ms**, inside the band 0.1.19's relay work predicted.

### Fixed

- **A refused limit change now says which limit to move, on the page.** The per-payment limit
  cannot sit above the 24-hour one, so lowering the 24-hour limit below it, or raising the
  per-payment limit above it, is refused — and the refusal used to reach only the log, while the
  page said a confirmation code was not accepted, for a change that involved no code. The page
  now names the limit to move first: lower the per-payment limit, or raise the 24-hour limit. Any
  other refusal that involved no code says the change was refused and points at the log.
- **A per-payment limit that could never apply is refused before a code is issued**, not after
  you have fetched and typed one.
- **The guard's own refusal names the control you are not editing**, in the log and the audit
  trail, where it used to name the one you had just typed into.
- **A confirmation code you never use is cleared when it expires**, file and record together, at
  the guard's next look. Before, the file stayed on disk indefinitely.
- **A zap receipt is only counted as accepted when a relay says so.** A relay that took the event
  and then dropped the socket used to read as accepted; it is now `no_answer`, and a pending
  receipt's last error names the relay.
- **No relay waits for another when a receipt is published.** Each relay is dialled and sent to on
  its own, so one dead relay no longer delays the live ones by the whole connect budget — the case
  that made a wallet's NWC response miss its window when one paired relay was down.
- **A concurrent subscribe and publish to one relay can no longer leak a socket.** Both now go
  through the app's one dial, so a torn relay-map write, and the unclosable connection it left
  behind, has no path.
- **A Settings save that is missing a field is refused whole**, instead of silently blanking the
  fields it did not carry. Browsers always send the whole form; this closes the hand-crafted case.
- **An unusable log level is refused on save**, with a message, rather than stored and ignored.
- **A refused Settings value is no longer echoed into the log.** The log says which key and why.

### Changed

- **The Sending page names the order the two limits move in**, in the hint above the cap fields.
- The start-up refusal for a per-payment limit above the 24-hour one in the compose environment
  says "24-hour limit", the phrase every other surface uses.
- Dependencies current (pure-Go sqlite 1.58.0, `golang.org/x/crypto` 0.56.0). A large test-only
  hardening of the log-redaction rules ships no behaviour change, and the gate now checks that
  `go.mod`'s toolchain floor matches the Go the pinned base images ship.

### Upgrading

**Nothing to do.** No migration (schema stays 15), no setting changes, no key baked or revoked by
the update. An in-place update recreates both containers; about 40 s with the app down.

## 0.1.19 — 2026-09-03

Three changes, all in the zap-receipt publish path, and all measured on the reference box with
the same six relays: the receipt publish went from **15.0 s to 5.3 s**, and with the dead default
relay gone it is expected under half a second. Nothing about receiving or sending changed.

### Fixed

- **A zap receipt publish no longer waits out a relay that is down.** go-nostr connects to each
  relay under a hardcoded 15-second timeout that no caller can shorten, and waits for every relay
  before returning — so one unreachable relay in the list cost every receipt a flat 15 seconds.
  The app now connects to each relay itself, under a five-second budget, and hands the library
  only relays that are already open. A relay that does not connect in time is one failed result,
  never a longer wait. A relay that has connected and is slow to answer is still waited for, as
  before.
- **`relay.nostr.band` is no longer a default relay.** Measured dead from three networks — TCP
  never completes — and, because it hangs rather than refuses, it consumed the whole connect
  budget on every publish. It was also the third relay every new pairing was prefilled with.
  Nothing replaces it; the defaults are `nos.lol`, `relay.damus.io` and `relay.primal.net`, and
  the Relays setting overrides them.

### Changed

- **The receipt log line says how long the publish took** (`publish_ms`), and when a publish was
  slow or partial, one DEBUG record per relay names its outcome and duration — `accepted`,
  `refused`, `over_budget` (it hung and ate the budget), `not_connected` (it failed fast) — so
  the relay costing the time can be named from a box rather than inferred.
- The `relays chosen for this publish` line now counts every relay the sender named, with a new
  `already_ours` field for the ones this node publishes to anyway; `named` equals `kept` plus
  `dropped` plus `already_ours`.

### Upgrading

**Nothing to do.** No migration, no setting changes. An operator who typed `relay.nostr.band`
into the Relays setting keeps it — the change is to the defaults only.

## 0.1.18 — 2026-09-02

Cut before the App Store submission, on the first fresh-install trip's findings and the first
Dependabot round. Nothing about what the app does changed.

### Fixed

- **A fresh install no longer lands on debug logging.** With no stored log level, the Settings
  page selected nothing, and a browser submits the first option of a select with nothing
  selected — `debug`. Saving the form to set the domain and address name wrote it without the
  operator touching the control. The page now shows the level actually in force, and a stored
  value that matches no option is parsed rather than mistaken for nothing.

### Changed

- **Built with Go 1.27.1.** Both images move to `golang:1.27-alpine`, pinned by digest, and the
  toolchain floor moves with them in the same change — so the gate tests the Go that ships
  rather than one either side of it.
- Dependency bumps proposed by Dependabot and gated before merge: `coder/websocket` 1.8.15,
  `golang.org/x/mod` 0.40.0, `google.golang.org/grpc` 1.83.2, `golang.org/x/net` 0.58.0; the
  base image refreshed to the current `1.27-alpine` build.
- The startup summary's redaction is now asserted on the rendered log record, both secrets,
  and the redaction table can no longer pass an entry whose value held no secret to leak.

### Upgrading

**Nothing to do.** No migration, no setting changes. If a fresh install of 0.1.17 left
`log_level` at `debug`, set it back to `info` on the Settings page once; the fix stops it
happening again but does not rewrite a stored choice.

## 0.1.17 — 2026-09-02

Two small things a reviewer would meet first, fixed before the App Store submission. Nothing
about what the app does changed.

### Fixed

- **A plain payment no longer writes an ERROR line.** An ordinary LNURL payment — and a
  Primal profile zap is one on the wire — settles like any other and owes no zap receipt.
  The obligation to publish one is recorded before that is known, deliberately, and the
  not-a-zap case was left for the retry loop, which reported it at ERROR about 45 seconds
  after every such payment. It is now cleared the moment it is known, at DEBUG.
- **The `sats` unit sits beside its input on the Sending page** instead of dropping onto a
  line of its own under each spending limit.

### Changed

- The images carry an OCI source label pointing at this repository.

### Upgrading

**Nothing to do.** No migration, no setting changes.

## 0.1.16 — 2026-08-31

The app has an icon. Nothing about what it does changed.

### Added

- **A mark.** An upturned umbrella catching zaps, in nostr purple, with `BZ` on the canopy. It
  is the browser-tab favicon, the touch icon, and the header mark beside the wordmark — one
  file for the last two, so the tab and the page cannot drift apart. The letterforms are cut
  from Archivo into path data, so the mark renders the same on a machine that has never heard
  of the font.

### Fixed

- Two things the page previews had been showing wrong for as long as nobody looked: the
  Connections page's budget read `0.000 sats per day` for any pairing with a budget, and the
  Sending page printed "This deployment does not permit sending" directly under "Sending is
  on". Both were preview-fixture defects, not app defects — the running app never showed
  them — but they were what a screenshot would have shown.

### Upgrading

**Nothing to do.** No migration, no setting changes.

## 0.1.15 — 2026-08-30

Outgoing zaps now say who they paid. A paired wallet app can tell this node, when it pays a
zap, who the payee is and what the comment was — and this node checks that claim against the
invoice it actually paid before keeping it. The result shows in the wallet app's history and on
BrollyZapper's own wallet page, where an outgoing zap used to be a bare arrow and an amount.

It reached a real box before it reached this release. The same code shipped first as the test
build `0.1.15-nwc-attribution` and and all three
wire changes below were confirmed against a real Amethyst build on a real phone, in both
directions: a wallet that knows about the feature and one that does not.

### Added

- **NWC-06 metadata on `pay_invoice` is accepted, bounded, verified, stored and echoed.** The
  client's signed zap request travels with the payment; the node binds it to the paid invoice's
  `description_hash`, so a stored label is a fact this node checked rather than a claim the
  client made. It comes back on `list_transactions` in the same `metadata.nostr` shape incoming
  zaps already use, so a client reads both directions with one parser. Bounded at NWC-06's
  4,096 characters. **A label can never cost a payment**: anything that does not verify is
  dropped and logged at INFO with a reason, and the payment settles regardless.
- **The info event advertises `extensions: 05 06`.** `05` is `list_transactions`, which this
  node has served all along and never advertised; `06` is the metadata convention above.
  Clients send metadata only to a wallet that advertises it, so this is the switch — and it
  ships last, after storage, so nothing is ever sent that would be discarded.
- **The admin wallet page names the payee** on an outgoing zap, as a shortened npub with the zap
  comment, and shows no receipt state on it. Nothing is fetched to do this; the node never
  resolves a profile.

### Changed

- **A payment with no memo now omits `description` entirely** instead of sending `""`. A zap
  invoice commits to a hash and carries no memo, so every outgoing zap was arriving with an
  empty string — which a wallet renders as a blank line where a label should be. Absent lets the
  client fall back to its own label. This is the one change every existing pairing sees, and it
  was checked against a wallet build that predates the feature.

### Fixed

- **The regtest stack had been dead for five weeks and nothing said so.** The relay's LMDB was
  on a macOS bind mount, and strfry's subscription threads read new events through a long-lived
  `mmap` that virtiofs never lets observe the write — so the relay accepted everything, stored
  everything, and delivered nothing to a subscription already open, with every visible signal
  healthy. Both relay databases are now named volumes, and a lint in the Go gate fails if one
  goes back.
- **The feature was dead on arrival and every unit test was green.** The six-line adapter
  between the LND decoder and the NWC service dropped `description_hash`, so the binding above
  refused every zap request for lacking a commitment that had never arrived. Found on the first
  regtest run that could reach it. Covered by a seam test, planted.

### Upgrading

**Nothing to do.** Migration 15 adds two nullable columns with `ALTER TABLE ADD COLUMN` — no
table rebuild, no touch on `balance_entries`. Downgrading to 0.1.14 is safe: the older binary
never visits a migration it does not know, and the two columns sit unread.

Attribution only appears for zaps paid *after* the wallet app starts sending metadata, which
for Amethyst means a build carrying its side of NWC-06. Zaps paid before that keep the rows they
have.

## 0.1.14 — 2026-08-28

One fix on top of 0.1.13: zaps sent from Primal web now arrive. Nothing else changed.

It reached a real box before it reached this release. The same code shipped first as the test
build `0.1.13-primal-patch` and and the fix was
confirmed against live Primal web traffic there rather than in a test alone. That is why this is
a patch release and not a candidate.

### Fixed

- **Zaps from Primal web are accepted.** Primal web percent-encodes the `nostr` parameter twice,
  so the zap request reached the callback as encoded text rather than JSON and was refused — every
  Primal web zap to this node failed. Rule 3 of the zap-request validation now attempts one further
  decode, and only when the parse has already failed and the bytes begin `%7B` or `%22`. The
  signature and id checks still run afterwards and are unchanged, so the fallback cannot make a
  request valid that was not: the worst an over-eager decode can do is reach the same refusal a
  rule later.

  It is a **workaround with an expiry**. The guard logs one INFO line per process when it fires;
  when that line stops appearing, the code goes. Review 2026-10-01. The upstream report is
  filed with Primal.

- The zap receipt's `description` tag is now taken from the verified request rather than from the
  bytes handed to the parser. The two were the same until the fallback above made them able to
  differ, and the tag must be the bytes whose signature was checked or a client discards the
  receipt after the invoice has been paid.

## 0.1.13 — 2026-08-27

The release that makes sending reachable again. 0.1.11 and 0.1.12 shipped with the spend gate
switchable only by editing a file umbrelOS overwrites on every app update, while the app's own
Sending page told the operator to change "this app's settings" — a place that did not exist. This
release replaces that with a route an operator can actually walk, and one that a compromised app
still cannot walk on its own.

### Added

- **Turning sending on is now an operator ceremony, not a config edit.** Ask for it on the Sending
  page and the guard writes a short-lived, single-use confirmation code into a file only you can
  read — on Umbrel, `Files → Apps → brollyzapper → data → guard → authorisation.txt`. Type the code
  back in and sending is enabled. No SSH, no compose edit, no restart.
- **The file says what it is authorising, in the guard's own words.** The guard composes that
  sentence, and the part of the app that faces the network cannot write it. So a confirmation
  cannot be quietly repurposed: a code issued to raise a limit to 50,000 sats cannot be redeemed
  for five million.
- **Spending limits are settable by the operator.** Both the 24-hour ceiling and the per-payment
  ceiling now live on the Sending page. **Lowering either takes one click. Raising either needs the
  same confirmation code**, because a limit the network-facing app could raise on its own would not
  be a limit.
- **The header shows which build is running**, so answering "which version is this?" no longer
  means reading container logs — which is not available to someone standing at the box with a
  phone.

### Changed

- **`GUARD_ALLOW_SENDING` has a different meaning, and its default is now `true`.** It is no longer
  the operator's gate; it is a *deployment ceiling* — "may sending ever be enabled here at all" —
  for a deployment that wants a hard "never". The operator's gate is now a latch stored in the
  guard's own directory, off on a fresh install, and that is what keeps BrollyZapper receive-only
  until you say otherwise. **A fresh install still cannot send until you perform the ceremony.**
- **`GUARD_MAX_SPEND_MSAT` and `GUARD_MAX_PAYMENT_MSAT` are initial values, not ceilings.** They
  seed the guard's stored limits on first start; afterwards the operator owns them. Treating them
  as ceilings would recreate the bug this release fixes — an unmovable limit set by package content
  nobody can reach.
- Turning sending **off** still takes one click and no code, and every route that ends sending now
  drops the latch — including a revocation you make at the node yourself. Re-enabling afterwards
  needs a fresh ceremony, deliberately: the app must never restore spending authority you removed.

### Fixed

- **Lightning address endpoints answer browsers.** Both LNURL legs returned `200` with no
  `Access-Control-Allow-Origin`, and `OPTIONS` returned `405`, so web clients such as Primal web
  could not zap this node at all. Native and mobile clients were unaffected, which is why it went
  unnoticed. The header is scoped to the two public endpoints and nothing else — the
  session-authenticated pages remain unreadable cross-origin.
- **Three kinds of security event were recorded nowhere.** `nwc.panic`, `connection.pause` and
  `connection.resume` were declared but never added to the audit vocabulary, and the auditor
  rejects an unknown event *before* writing its log line — so the containment added in 0.1.12 wrote
  neither a durable row nor a log entry, while every test passed. They now appear in the Security
  page's trail. The vocabulary is read from the source instead of hand-mirrored, so the same class
  of gap cannot reappear silently.
- A refused over-limit payment no longer costs a synchronous disk write, on a path a compromised
  app could drive at will.

### Diagnostics

- The inbound NWC log line now names **which encryption scheme a client asked for** — `absent`,
  `nip04`, `nip44_v2` or `unsupported` — which was previously unanswerable: the line said only that
  an encryption tag was present. `unsupported` is reported as that word rather than the client's own
  string, so nothing a client chose the contents of reaches the log. DEBUG, as that line already is.

### Upgrading

**Nothing to do.** If sending was enabled before the upgrade, it stays enabled: the guard reads a
live spend macaroon as your prior consent and sets the latch on. If it was off, it stays off.

Two things worth knowing if you are changing settings around the upgrade:

- A restart must **recreate** containers, not merely restart them — a container's environment is
  fixed at creation. On Umbrel, restarting the app from the desktop does this; `docker restart` does
  not.
- `LOG_LEVEL` set in the environment loses to the level stored in the app's settings, which is
  applied afterwards. Change it in the admin UI.
