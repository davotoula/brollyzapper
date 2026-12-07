package guard_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/davotoula/brollyzapper/internal/guard"
	"github.com/davotoula/brollyzapper/internal/lnd/lndtest"
	"github.com/davotoula/brollyzapper/internal/lnd/lnrpc"
	"github.com/davotoula/brollyzapper/internal/lnd/lnrpc/routerrpc"
)

// capScript is the regtest suite that tells the guard's refusals apart from
// LND's own errors by the text the guard prefixes them with.
var capScript = filepath.Join("..", "..", "regtest", "cap.sh")

// The function in capScript that does it, and the one shape this test can read
// its pattern from: a single-quoted `grep -q` on the definition line.
var refusedByTheGuard = regexp.MustCompile(`(?m)^refused_by_the_guard\(\)[^\n]*\bgrep -q '([^']*)'`)

// capScriptsRefusalPattern is the text regtest/cap.sh greps a refusal for, and
// the line it is on.
//
// READ OUT OF THE SCRIPT, never restated here. The fact is "what the guard
// prefixes a refusal with", and it is already stated twice: errSpendRefused,
// and cap.sh's refused_by_the_guard. A third copy in this file would be updated
// by the branch that rewords the first, without opening the second — which is
// how as0.12 changed the window sentence under a green gate and left cap.sh
// expecting the old one (zu5.15). Reading the script's own pattern means the
// only way to make this test pass again is to make the two agree.
//
// Fails rather than skips on anything it cannot read: a tie that finds nothing
// to tie must not pass.
func capScriptsRefusalPattern(t *testing.T) (pattern string, line int) {
	t.Helper()
	raw, err := os.ReadFile(capScript)
	if err != nil {
		t.Fatalf("reading %s, whose refused_by_the_guard this test ties to the guard's "+
			"refusals: %v", capScript, err)
	}
	src := string(raw)
	found := refusedByTheGuard.FindAllStringSubmatchIndex(src, -1)
	if len(found) != 1 {
		t.Fatalf("%s: found %d definitions of refused_by_the_guard() with a single-quoted "+
			"`grep -q` on the same line, want exactly 1. This test reads the pattern from there; "+
			"if the function moved or changed shape, change this test to read it, not to skip",
			capScript, len(found))
	}
	pattern = src[found[0][2]:found[0][3]]
	line = strings.Count(src[:found[0][0]], "\n") + 1
	if pattern == "" {
		t.Fatalf("%s:%d: refused_by_the_guard greps for the empty string, which every "+
			"answer matches", capScript, line)
	}
	// Compared below as a fixed string, so it has to BE one: a basic regular
	// expression with a metacharacter in it would match text this test's
	// strings.Contains does not, and the tie would be checking something else.
	if strings.ContainsAny(pattern, `.[]*^$\`) {
		t.Fatalf("%s:%d: refused_by_the_guard's pattern %q is a regular expression, not a "+
			"fixed string; this test compares it as one", capScript, line, pattern)
	}
	return pattern, line
}

// Every refusal the guard sends LND carries the text regtest/cap.sh tells a
// guard refusal by.
//
// zu5.15. cap.sh asks "did the GUARD refuse this?" by grepping lncli's output
// for that text, and nothing in the gate read the script: a branch that
// reworded errSpendRefused, and updated every Go test beside it, would be green
// here and turn every refusal in cap.sh into an "allowed" payment, found by the
// next Docker run. This test is what that branch now trips over.
//
// EACH CALLER, not the attachment once. refuseSpend is the one place the
// prefix is attached today, and InterceptRequest has four calls to it: an
// unreadable request, an attempt it cannot price, an attempt it cannot write
// down, and the three limits. A refusal added later that builds its own error
// instead would be exactly the drift this exists for, so every caller is
// driven, through the node, and what is asserted is the error LND relays — the
// text that reaches lncli, not a value inside the guard.
//
// AND EACH LIMIT, though the three share one call today. Splitting that switch
// so a branch returns its own error is the likeliest way a refusal loses the
// prefix, and one case per call site would not see it. The window case is also
// the refusal cap.sh's first criterion is about. Two review passes proposed
// cutting to one case per call site; this is why not.
func TestEveryGuardRefusalCarriesTheTextCapShGrepsFor(t *testing.T) {
	pattern, line := capScriptsRefusalPattern(t)

	refused := func(t *testing.T, feedback *lnrpc.InterceptFeedback) {
		t.Helper()
		got := feedback.GetError()
		if got == "" {
			t.Fatal("the attempt was allowed; this case has to reach a refusal to say anything")
		}
		if !strings.Contains(got, pattern) {
			t.Errorf("the guard refused with %q, which does not contain %q — the text "+
				"%s:%d (refused_by_the_guard) greps for to tell the guard's refusals from LND's own "+
				"errors. Change them together: with this one changed alone, cap.sh reads every "+
				"refusal as an allowed payment", got, pattern, capScript, line)
		}
	}

	node := lndtest.Start(t)
	d := guardDirs(t, node)
	g := openGuardWithCaps(t, node, d, caps{window: 10_000, payment: 8_000})
	serveMiddleware(t, node, g)

	t.Run("an unreadable request", func(t *testing.T) {
		refused(t, node.Intercept(t, &lnrpc.RPCMiddlewareRequest{
			RequestId: 1,
			InterceptType: &lnrpc.RPCMiddlewareRequest_Request{Request: &lnrpc.RPCMessage{
				MethodFullUri: lndtest.SendPaymentMethod,
				TypeName:      "routerrpc.SendPaymentRequest",
				Serialized:    []byte{0xff, 0xff, 0xff, 0xff},
			}},
		}))
	})
	t.Run("an invoice the node will not decode", func(t *testing.T) {
		refused(t, node.Intercept(t, lndtest.SendPaymentIntercept(t, 2, "",
			&routerrpc.SendPaymentRequest{PaymentRequest: "lnbc-nonsense"})))
	})
	t.Run("no amount anywhere", func(t *testing.T) {
		refused(t, node.Intercept(t, lndtest.SendPaymentIntercept(t, 3, "",
			&routerrpc.SendPaymentRequest{})))
	})
	t.Run("over the per-payment cap", func(t *testing.T) {
		refused(t, attempt(t, node, 4, invoiceFor(t, node, "too-big", 9_000)))
	})
	t.Run("over the window", func(t *testing.T) {
		if f := attempt(t, node, 5, invoiceFor(t, node, "first", 6_000)); f.GetError() != "" {
			t.Fatalf("6 000 msat into an empty 10 000 msat window was refused: %q", f.GetError())
		}
		refused(t, attempt(t, node, 6, invoiceFor(t, node, "second", 6_000)))
	})
	t.Run("an attempt it cannot write down", func(t *testing.T) {
		// 1 000 msat fits the 4 000 left, so only the write can refuse it. The
		// directory is what stateStore writes beside and renames into, the same
		// failure operator_test.go uses for a read-only volume.
		if os.Geteuid() == 0 {
			t.Skip("root writes through directory permissions; this needs a write that fails")
		}
		if err := os.Chmod(d.data, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(d.data, 0o700) })
		refused(t, attempt(t, node, 7, invoiceFor(t, node, "unwritable", 1_000)))
	})
	t.Run("at the record bound", func(t *testing.T) {
		bounded := lndtest.Start(t)
		bd := guardDirs(t, bounded)
		bg := openGuardFull(t, bounded, bd, guard.Options{MaxWindowAttempts: 1},
			serverAddr(), true, caps{window: 1_000_000, payment: 1_000_000})
		serveMiddleware(t, bounded, bg)
		if f := attempt(t, bounded, 1, invoiceFor(t, bounded, "filler", 1_000)); f.GetError() != "" {
			t.Fatalf("the one attempt the bound allows was refused: %q", f.GetError())
		}
		refused(t, attempt(t, bounded, 2, invoiceFor(t, bounded, "over-the-bound", 1_000)))
	})
}
