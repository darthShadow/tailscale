// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
)

// directPathWriteSites lists every function that writes the state that
// DirectPathFunc publishes: it assigns bestAddr (directly or through a nested
// field), trustBestAddrUntil or liveUntil on an endpoint, or calls
// setBestAddrLocked or clearBestAddrLocked. Each value names the mutators that
// publish for it: the outermost functions of one endpoint lock section that call
// publishDirectPathLocked once, at their end. A writer that publishes for itself
// names itself. Nested helpers name their callers' mutators and never publish.
// An empty list means the write is not a published change.
//
// What the test enforces: every writer the scan finds is a key here, every key
// still writes, and the functions that call publishDirectPathLocked are exactly
// the union of the lists. It does not check that a helper's list is complete: a
// new caller of a helper that reaches no listed mutator is caught only by the
// behavior tests (TestDirectPathDeletionWithoutRecoveryPublishesAClear found
// such a gap in sendDiscoPingsLocked's callers). When a function starts calling
// a helper below, add it to the helper's row and make it publish.
//
// The scan sees only writes through a receiver variable named de or ep (the names
// the package gives an endpoint), so a write through any other name is invisible
// to it; see endpointReceivers.
var directPathWriteSites = map[string][]string{
	// Nested helpers: they publish nothing themselves.
	"revalidateLocked": {"noteConnectivityChange"},
	// stopLivenessLocked ends the silence window: its callers are the helpers
	// that clear or replace bestAddr (clearBestAddrLocked, which resetLocked also
	// reaches, changedActiveDiscoLocked, and setBestAddrLocked on a relay takeover,
	// which handlePongConnLocked can reach) and noteConnectivityChange.
	"stopLivenessLocked": {
		"noteConnectivityChange", "checkAndUpdateDiscoKey", "updateFromNode", "upsertPeerLocked",
		"HandleDiscoKeyAdvertisement", "udpRelayEndpointReady", "handlePongConnLocked", "discoPingTimeout",
		"noteBadEndpoint", "stopAndReset",
	},
	// refreshFromLatePongLocked renews the path for a late reply; handlePongConnLocked
	// publishes for it. pingCandidatesLocked writes no published state.
	"refreshFromLatePongLocked": {"handlePongConnLocked"},
	"setBestAddrLocked": {
		"handlePongConnLocked", "udpRelayEndpointReady", "updateFromNode", "UpdateNetmapDelta",
		"addCandidateEndpoint", "handleCallMeMaybe", "discoPingTimeout", "noteBadEndpoint",
		"noteConnectivityChange", "stopAndReset", "runHeartbeat", "sendData",
	},
	// runHeartbeat and sendData reach it through sendDiscoPingsLocked.
	"deleteEndpointLocked": {
		"updateFromNode", "UpdateNetmapDelta", "addCandidateEndpoint", "handleCallMeMaybe", "runHeartbeat",
		"sendData",
	},
	"clearBestAddrLocked": {"discoPingTimeout", "noteBadEndpoint", "noteConnectivityChange", "stopAndReset"},
	"resetLocked":         {"stopAndReset"},
	"changedActiveDiscoLocked": {
		"checkAndUpdateDiscoKey", "updateFromNode", "upsertPeerLocked", "HandleDiscoKeyAdvertisement",
	},

	// Mutators.
	"onSilenceExpiry":        {"onSilenceExpiry"},
	"udpRelayEndpointReady":  {"udpRelayEndpointReady"},
	"discoPingTimeout":       {"discoPingTimeout"},
	"noteBadEndpoint":        {"noteBadEndpoint"},
	"noteConnectivityChange": {"noteConnectivityChange"},
	"handlePongConnLocked":   {"handlePongConnLocked"},

	// WireGuard-only hints and the trust extension of a receive: not a published
	// change (a WireGuard-only peer has no disco key, and a receive is no pong).
	"noteRecvActivity":           nil,
	"addrForWireGuardSendLocked": nil,
}

// directPathPublishers lists every function that calls publishDirectPathLocked:
// the union of the mutators above.
func directPathPublishers() []string {
	set := map[string]bool{}
	for _, mutators := range directPathWriteSites {
		for _, m := range mutators {
			set[m] = true
		}
	}
	return slices.Sorted(maps.Keys(set))
}

// directPathStateFields are the endpoint fields whose writes change the
// published path.
var directPathStateFields = map[string]bool{
	"bestAddr":           true,
	"trustBestAddrUntil": true,
	"liveUntil":          true,
}

// directPathStateSetters are the endpoint methods that write those fields.
var directPathStateSetters = map[string]bool{
	"setBestAddrLocked":   true,
	"clearBestAddrLocked": true,
}

// endpointReceivers are the only variable names the scan treats as an endpoint,
// because the package gives an endpoint no other name and other types have
// fields of the same names (probeUDPLifetime.bestAddr). A write through another
// name (an alias such as `e := de`, a parameter, a closure variable) is not seen.
var endpointReceivers = map[string]bool{"de": true, "ep": true}

// writesEndpointState reports whether the assignment target e is, or is inside,
// one of an endpoint's published state fields.
func writesEndpointState(e ast.Expr) bool {
	field := false
	for {
		switch x := e.(type) {
		case *ast.SelectorExpr:
			if directPathStateFields[x.Sel.Name] {
				field = true
			}
			e = x.X
		case *ast.IndexExpr:
			e = x.X
		case *ast.StarExpr:
			e = x.X
		case *ast.ParenExpr:
			e = x.X
		case *ast.Ident:
			return field && endpointReceivers[x.Name]
		default:
			return false
		}
	}
}

// scanDirectPathWriteSites parses the package's non-test files and returns the
// functions that write endpoint state, and the functions that call
// publishDirectPathLocked.
func scanDirectPathWriteSites(t *testing.T) (writers, publishers map[string]bool) {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	writers, publishers = map[string]bool{}, map[string]bool{}
	fset := token.NewFileSet()
	for _, ent := range entries {
		name := ent.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.AssignStmt:
					for _, lhs := range x.Lhs {
						if writesEndpointState(lhs) {
							writers[fn.Name.Name] = true
						}
					}
				case *ast.IncDecStmt:
					if writesEndpointState(x.X) {
						writers[fn.Name.Name] = true
					}
				case *ast.CallExpr:
					if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
						if directPathStateSetters[sel.Sel.Name] {
							writers[fn.Name.Name] = true
						}
						if sel.Sel.Name == "publishDirectPathLocked" {
							publishers[fn.Name.Name] = true
						}
					}
				default: // no other node writes the state or publishes
				}
				return true
			})
		}
	}
	return writers, publishers
}

// Every function that writes the published path state is named in the table, and
// exactly the table's mutators publish, so a new write cannot go unpublished and a
// nested helper cannot publish a second time.
func TestDirectPathEveryWriteSiteIsCovered(t *testing.T) {
	writers, publishers := scanDirectPathWriteSites(t)
	for _, name := range slices.Sorted(maps.Keys(writers)) {
		if _, ok := directPathWriteSites[name]; !ok {
			t.Errorf("%s writes the published direct path state but directpath_writesites_test.go does not name it: "+
				"publish from its mutator (publishDirectPathLocked) and add a row", name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(directPathWriteSites)) {
		if !writers[name] {
			t.Errorf("the table names %s, which no longer writes the published direct path state", name)
		}
	}
	want := directPathPublishers()
	got := slices.Sorted(maps.Keys(publishers))
	if !slices.Equal(got, want) {
		t.Errorf("functions that call publishDirectPathLocked: %v, want exactly the table's mutators %v", got, want)
	}
}
