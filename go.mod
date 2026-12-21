module github.com/davotoula/brollyzapper

go 1.27.0

// The floor for the BUILD toolchain, separate from the language version above.
//
// Without it, `go` used whatever was installed — which locally was 1.25.0, so
// the binaries the gate tested carried every standard-library vulnerability
// fixed since then while the binaries that SHIPPED were built by the
// golang:1.26-alpine the Dockerfiles pinned AT THE TIME, and did not.
// govulncheck reported 32 of them the first time it ran, all in crypto/tls,
// crypto/x509, net/http and html/template, and all reachable (review L12).
// This is the floor, not a pin: a newer toolchain in the image is used as-is.
//
// IT MUST NEVER EXCEED THE GO THE PINNED IMAGES SHIP, and NOTHING ENFORCED
// THAT when this was written — which is why it is written here rather than
// assumed. `make toolchain-floor` does now (0vk.39), and in both directions: a
// floor BELOW the image is refused too. This line governs
// the gate: locally GOTOOLCHAIN is `auto`, so `go` downloads exactly this
// toolchain, and on CI setup-go reads THIS line (not the `go` directive above)
// and puts that Go on PATH. It does NOT reach the image build. Both Dockerfiles
// set GOTOOLCHAIN=local, and under `local` a toolchain line is inert: a floor
// above the image is silently ignored and the image's own Go compiles anyway.
// Measured, not assumed (0vk.35) — with `toolchain go1.28.0` planted here, a
// `--no-cache` image build succeeded on a base shipping go1.27.1.
//
// So the dangerous direction is floor ABOVE image: govulncheck would run under
// the newer Go and report clean while the shipped binaries were built by the
// older one and still carried whatever it had. Keeping the two equal is a
// HUMAN step, and the patch level is READ OUT OF THE IMAGE rather than guessed:
//
//	docker run --rm --platform linux/amd64 golang@sha256:<digest> go version
//
// Read that way for 1.27 (0vk.35): golang:1.27-alpine@sha256:26402d86… ships
// go1.27.1 on both linux/amd64 and linux/arm64, so this line and the two FROM
// digests moved in one change. BrollyZap-0vk.39 is the bead to make it
// mechanical — `make toolchain-floor` now asserts the pairing from the registry.
//
// Moved again 14 Oct 2026 (BrollyZap-yxc): golang:1.27-alpine@sha256:f92b6ef8…
// ships go1.27.2 on both platforms (read with the command above), and 1.27.2
// carries the fixes for twelve standard-library advisories govulncheck reported
// reachable at 1.27.1 — html/template, the HTTP/1 and HTTP/2 server, MIME
// header parsing, crypto/tls. The floor and the two digests moved together.
//
// Moved again 21 Oct 2026 (BrollyZap-bg0): golang:1.27-alpine@sha256:f2c872bc…
// ships go1.27.3 on both platforms (GOLANG_VERSION in the image config, read
// for linux/amd64 and linux/arm64; `make toolchain-floor` asserts the amd64
// half alone, by design), and 1.27.3 carries the fix for
// GO-2026-6809 — a crypto/x509 denylist of compromised intermediate
// certificates, reachable from every outbound TLS the server makes under
// system roots. The floor and the two digests moved together.
//
// Moved again 14 Nov 2026 (BrollyZap-c75): golang:1.27-alpine@sha256:eb61c387…
// ships go1.27.4 on both platforms (GOLANG_VERSION in the image config, read
// for linux/amd64 and linux/arm64), and 1.27.4 carries the fix for
// GO-2026-6859 — an HTTP/1 server crash from a MaxBytesReader header race in
// net/http, reachable from the server's own listeners. The floor and the two
// digests moved together; nothing else moved.
//
// Moved again 14 Dec 2026 (BrollyZap-6bv): golang:1.27-alpine@sha256:116c17d8…
// ships go1.27.5 on both platforms (GOLANG_VERSION in the image config, read
// for linux/amd64 and linux/arm64), and 1.27.5 carries the fixes for six
// standard-library advisories govulncheck reported reachable at 1.27.4 —
// GO-2026-7037, -7038, -7039, -7049, -7051 and -7052, in net/http,
// net/http/httputil, mime/multipart and encoding/json. The floor and the two
// digests moved together and, as on 14 Oct (x/net v0.60.0, ee9f6be), that was
// not enough: GO-2026-7051 (IDNA processing) is also in golang.org/x/net,
// fixed there in v0.64.0, and with the floor alone govulncheck still reported
// it through x/net v0.62.0. So the floor landed in one PR with Dependabot's
// module bump (cherry-picked from its PR 135), which carries x/net v0.64.0 as
// an indirect.
toolchain go1.27.5

require (
	github.com/coder/websocket v1.8.16
	github.com/nbd-wtf/go-nostr v0.52.3
	golang.org/x/crypto v0.62.0
	golang.org/x/mod v0.44.0
	google.golang.org/grpc v1.86.0
	google.golang.org/protobuf v1.36.12
	gopkg.in/macaroon.v2 v2.1.0
	gopkg.in/yaml.v3 v3.0.1
	modernc.org/sqlite v1.64.0
	rsc.io/qr v0.2.0
)

require (
	github.com/ImVexed/fasturl v0.0.0-20230304231329-4e41488060f3 // indirect
	github.com/btcsuite/btcd/btcec/v2 v2.3.4 // indirect
	github.com/btcsuite/btcd/btcutil v1.1.5 // indirect
	github.com/btcsuite/btcd/chaincfg/chainhash v1.1.0 // indirect
	github.com/bytedance/sonic v1.13.1 // indirect
	github.com/bytedance/sonic/loader v0.2.4 // indirect
	github.com/cloudwego/base64x v0.1.5 // indirect
	github.com/decred/dcrd/crypto/blake256 v1.1.0 // indirect
	github.com/decred/dcrd/dcrec/secp256k1/v4 v4.4.0 // indirect
	github.com/dustin/go-humanize v1.1.0 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/josharian/intern v1.0.0 // indirect
	github.com/json-iterator/go v1.1.12 // indirect
	github.com/klauspost/cpuid/v2 v2.2.10 // indirect
	github.com/mailru/easyjson v0.9.0 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/modern-go/concurrent v0.0.0-20180306012644-bacd9c7ef1dd // indirect
	github.com/modern-go/reflect2 v1.0.2 // indirect
	github.com/ncruces/go-strftime v1.1.0 // indirect
	github.com/puzpuzpuz/xsync/v3 v3.5.1 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	github.com/tidwall/gjson v1.18.0 // indirect
	github.com/tidwall/match v1.1.1 // indirect
	github.com/tidwall/pretty v1.2.1 // indirect
	github.com/twitchyliquid64/golang-asm v0.15.1 // indirect
	golang.org/x/arch v0.15.0 // indirect
	golang.org/x/exp v0.0.0-20250305212735-054e65f0b394 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260921155816-b14227669459 // indirect
	modernc.org/libc v1.80.1 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.12.1 // indirect
)

// The project's ONLY replace: a fork of go-nostr carrying three commits, each a
// separate concern and each reviewable alone.
//
//  1. Relay.close() cancelled the connection context and then read a field the
//     writer goroutine nils on that same cancellation — a nil-pointer
//     dereference inside the library, and there is no recover() anywhere in this
//     tree. The fix reads the field into a local BEFORE cancelling (bym).
//  2. The three residual races on the same two fields: Subscribe reading
//     Connection while the writer nils it, close()'s read when the cancellation
//     came from a parent context, and ConnectionError written unsynchronised.
//     All reproduced under -race, then fixed with closeMutex (o34.19).
//  3. WithDialAddressCheck, a dial-time hook that hands the caller the relay's
//     URL and the address actually resolved for it, and lets it refuse. It
//     closes the TOCTOU in this app's SSRF filter: internal/nostr resolved and
//     checked, and the library then resolved again. The URL is what lets the
//     caller exempt its own configured relays, which may legitimately be on a
//     private network (vz1.4).
//
// Pinned by full commit hash, never a branch or a tag: either can be moved by
// whoever owns the fork. internal/arch asserts the target, the exact pin, and
// that the fork's own go.mod still hashes to upstream's — so it cannot have
// gained a dependency.
//
// This is NOT a carry awaiting a merge. Upstream is archived and read-only; the
// exit is the migration to fiatjaf.com/nostr, which re-evaluates the hook
// against that library's dial API.
//
// Dependabot cannot maintain this line and is not expected to (0vk.25). A
// replace target is outside the module graph it resolves, and this target is a
// commit hash on a fork of an archive — there is no newer version to find. If a
// gomod PR ever proposes a go-nostr bump, it is proposing the UPSTREAM version
// that this directive then overrides: harmless, and not the upgrade it looks
// like. Moving the fork is a manual pin change; leaving the fork is o34.18.
//
//	full reasoning: the design's §1, "go-nostr is now a
//	                pinned fork, and upstream is gone"
//	beads:          BrollyZap-bym, o34.19, vz1.4; o34.18 is the exit
//	fork:           github.com/davotoula/go-nostr @ b11ed54488455ac0b611e404dd3608edde20add8
replace github.com/nbd-wtf/go-nostr => github.com/davotoula/go-nostr v0.52.4-0.20260824010951-b11ed5448845
