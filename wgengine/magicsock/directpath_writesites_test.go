// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"cmp"
	"go/types"
	"slices"
	"testing"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

// directPathStateFields are the endpoint fields whose writes change the
// published path.
var directPathStateFields = []string{"bestAddr", "trustBestAddrUntil", "liveUntil"}

// directPathUnpublished names the functions whose writes are no published
// change, with the reason.
var directPathUnpublished = map[string]string{
	"noteRecvActivity":           "a WireGuard-only peer has no disco key, and a receive is no pong",
	"addrForWireGuardSendLocked": "a WireGuard-only peer has no disco key",
}

// directPathSomePaths names the functions that end one of their paths without
// publishing on purpose, with the reason. They must still publish on another.
var directPathSomePaths = map[string]string{
	"handlePongConnLocked": "a pong that is late or not for the best address changes nothing",
}

// pathWrites is the state of one endpoint lock section at one instruction.
type pathWrites struct {
	reached  bool
	changed  bool // a published field may have changed since the last publish
	deferred bool // a deferred publish runs at every return from here
}

// writeSites finds, for every function of the package, whether it can return
// with a published field changed and not published.
type writeSites struct {
	endpoint types.Type
	leaves   map[*ssa.Function]bool // its caller must publish for it
}

func (w *writeSites) isField(v ssa.Value, names ...string) bool {
	for {
		fa, ok := v.(*ssa.FieldAddr)
		if !ok {
			return false
		}
		if p, ok := fa.X.Type().Underlying().(*types.Pointer); ok && types.Identical(p.Elem(), w.endpoint) {
			st, ok := p.Elem().Underlying().(*types.Struct)
			return ok && slices.Contains(names, st.Field(fa.Field).Name())
		}
		v = fa.X // a write to bestAddr.ap changes bestAddr
	}
}

func isPublish(c *ssa.CallCommon) bool {
	fn := c.StaticCallee()
	return fn != nil && fn.Name() == "publishDirectPathLocked"
}

// owns reports whether fn itself takes an endpoint's lock and whether it publishes.
func (w *writeSites) owns(fn *ssa.Function) (locks, publishes bool) {
	for _, b := range fn.Blocks {
		for _, i := range b.Instrs {
			c, ok := i.(ssa.CallInstruction)
			if !ok {
				continue
			}
			publishes = publishes || isPublish(c.Common())
			if to := c.Common().StaticCallee(); to != nil && to.Name() == "Lock" && len(c.Common().Args) > 0 {
				locks = locks || w.isField(c.Common().Args[0], "mu")
			}
		}
	}
	return locks, publishes
}

// step applies one instruction to s.
func (w *writeSites) step(i ssa.Instruction, s *pathWrites) {
	if st, ok := i.(*ssa.Store); ok && w.isField(st.Addr, directPathStateFields...) {
		s.changed = true
	}
	switch i := i.(type) {
	case *ssa.Defer:
		if isPublish(i.Common()) {
			s.deferred = true
			return
		}
	case *ssa.Call:
		if isPublish(i.Common()) {
			s.changed = false
			return
		}
	default:
	}
	// A call, a function literal and a function passed as a value all name the
	// function they run as an operand.
	for _, op := range i.Operands(nil) {
		if fn, ok := (*op).(*ssa.Function); ok && w.leaves[fn] {
			s.changed = true
		}
	}
}

// unpublished reports whether fn can return with a change that it did not publish.
func (w *writeSites) unpublished(fn *ssa.Function) bool {
	in := make([]pathWrites, len(fn.Blocks))
	in[0].reached = true
	found := false
	for work := []*ssa.BasicBlock{fn.Blocks[0]}; len(work) > 0; {
		b := work[0]
		work = work[1:]
		s := in[b.Index]
		for _, i := range b.Instrs {
			w.step(i, &s)
			if _, ok := i.(*ssa.Return); ok {
				found = found || s.changed && !s.deferred
			}
		}
		for _, to := range b.Succs {
			old := in[to.Index]
			next := s
			if old.reached {
				next.changed = old.changed || s.changed
				next.deferred = old.deferred && s.deferred
			}
			if next != old {
				in[to.Index] = next
				work = append(work, to)
			}
		}
	}
	return found
}

// outer is the name of the method or function that holds fn, which may be a literal.
func outer(fn *ssa.Function) string {
	for fn.Parent() != nil {
		fn = fn.Parent()
	}
	return fn.Name()
}

// Every lock section that can change an endpoint's published direct path
// publishes it before it returns, whatever helper made the change, and no
// helper publishes in a section it does not own. The two tables above excuse
// whole functions: one in directPathSomePaths only has to publish on some path,
// so another unpublished path added to it goes unseen. The test reads the
// compiled form of the package, so a new caller of a helper and a write through
// another variable name are both seen. It does not follow calls through an
// interface or a stored function.
func TestDirectPathEveryWriteSiteIsCovered(t *testing.T) {
	pkgs, err := packages.Load(&packages.Config{Mode: packages.LoadSyntax}, ".")
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 1 || len(pkgs[0].Errors) > 0 {
		t.Fatalf("loaded %d packages, want this one without errors: %v", len(pkgs), pkgs)
	}
	prog, _ := ssautil.Packages(pkgs, 0)
	prog.Build()
	w := &writeSites{
		endpoint: pkgs[0].Types.Scope().Lookup("endpoint").Type(),
		leaves:   map[*ssa.Function]bool{},
	}
	var funcs []*ssa.Function
	named := map[string]bool{}
	for fn := range ssautil.AllFunctions(prog) {
		if fn.Blocks != nil {
			funcs = append(funcs, fn)
			named[fn.Name()] = true
		}
	}
	slices.SortFunc(funcs, func(a, b *ssa.Function) int {
		return cmp.Or(cmp.Compare(a.Pos(), b.Pos()), cmp.Compare(a.String(), b.String()))
	})
	for changed := true; changed; {
		changed = false
		for _, fn := range funcs {
			if locks, _ := w.owns(fn); locks || w.leaves[fn] || directPathUnpublished[outer(fn)] != "" {
				continue
			}
			if w.unpublished(fn) {
				w.leaves[fn] = true
				changed = true
			}
		}
	}

	sections := 0
	for _, fn := range funcs {
		name, at := outer(fn), prog.Fset.Position(fn.Pos())
		locks, publishes := w.owns(fn)
		if publishes && !locks {
			t.Errorf("%v: %s publishes in a lock section that its caller owns", at, name)
		}
		if publishes {
			sections++
		}
		if !locks || directPathUnpublished[name] != "" || !w.unpublished(fn) {
			continue
		}
		if directPathSomePaths[name] != "" && publishes {
			continue
		}
		t.Errorf("%v: %s can change the published direct path and return without publishDirectPathLocked", at, name)
	}
	if sections == 0 {
		t.Error("found no lock section that publishes: the scan reads the wrong code")
	}
	for _, table := range []map[string]string{directPathUnpublished, directPathSomePaths} {
		for name := range table {
			if !named[name] {
				t.Errorf("the tables name %s, which no longer exists", name)
			}
		}
	}
}
