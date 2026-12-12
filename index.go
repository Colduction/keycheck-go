package keycheck

import (
	"fmt"
	"reflect"
)

// Route associates a routing value with an ordered list of chains.
// The zero value contains no chains.
type Route[T any, V comparable] struct {
	// Value is the route's lookup key. It must remain comparable and equal to itself
	// after any normalization.
	Value V

	// Chains are borrowed until compilation completes.
	Chains []Chain[T]
}

// On groups chains for a routing value. It borrows the chain list until
// [CompileIndexed] snapshots it. The same value may appear in multiple routes.
func On[T any, V comparable](value V, chains ...Chain[T]) Route[T, V] {
	return Route[T, V]{Value: value, Chains: chains}
}

// IndexOptions customizes indexed compilation. The zero value uses the same
// defaults as [CompileIndexed]. Configuration is read only during compilation.
type IndexOptions[V comparable] struct {
	// Normalize transforms route values, fallback keys, and present selections
	// before lookup. Nil uses the original value. The function must be deterministic
	// and safe for the program's callers. Its costs and panics belong to the caller.
	Normalize func(V) V

	// Missing names an existing route for an absent selection.
	// Nil selects no chains. Compilation snapshots the value.
	Missing *V

	// Unknown names an existing route for a present but unmapped selection.
	// Nil selects no chains. Compilation snapshots the value.
	Unknown *V

	// Compiler applies one budget across all routes.
	Compiler Compiler

	// MaxRoutes limits the number of route declarations, including duplicates
	// and empty routes. Zero allows any count. Negative values are invalid.
	MaxRoutes int

	// IndexCapacity hints at the number of distinct normalized route values.
	// A negative value disables preallocation. Positive hints are capped at the
	// route count and chain limit. The index grows as needed.
	//
	// Default: up to 256 routes when zero.
	IndexCapacity int

	// RejectDuplicates rejects a repeated normalized value with [ErrDuplicateRoute].
	// Otherwise matching chains are combined in declaration order.
	RejectDuplicates bool
}

// IndexedProgram selects one [Program] by value before evaluating its chains.
// It supports concurrent use under the same conditions as [Program], including
// safe concurrent use of the routing selector and any normalizer.
// The zero value selects no chains.
type IndexedProgram[T any, V comparable] struct {
	selector   Selector[T, V]
	normalize  func(V) V
	routes     map[V]Program[T]
	missing    Program[T]
	unknown    Program[T]
	maxMatches int
	maxTrace   int
	dynamic    bool
}

// CompileIndexed compiles routes with the default [IndexOptions].
// It preserves declaration order within each value. Chain indices count all
// declared chains across routes, including empty chains and other values.
// Missing and unmapped selections reach no chains. A nil selector returns
// [ErrInvalidKey]. See [IndexOptions.Compile] for validation and ownership.
func CompileIndexed[T any, V comparable](selector Selector[T, V], routes ...Route[T, V]) (*IndexedProgram[T, V], error) {
	return (IndexOptions[V]{}).Compile(selector, routes...)
}

// CompileIndexed applies the compiler's limits to [CompileIndexed].
// All routes share the same budgets and regex cache.
func (c Compiler) CompileIndexed[T any, V comparable](selector Selector[T, V], routes ...Route[T, V]) (*IndexedProgram[T, V], error) {
	return (IndexOptions[V]{Compiler: c}).Compile(selector, routes...)
}

// Compile snapshots and validates all chains under the rules of [Compiler.Compile].
// Routes without chains are ignored. A route with only empty chains is an
// explicit match for routing purposes and produces no results.
// Invalid route values, including NaN and unhashable interface values, return
// a [CompileError] wrapping [ErrInvalidRoute] at the route's first chain.
// Negative limits return [ErrInvalidLimit]. Exceeding [IndexOptions.MaxRoutes]
// returns [ErrTooManyRoutes]. Undefined fallback values return [ErrUnknownRoute].
// A nil selector returns [ErrInvalidKey]. Errors never return a partial index.
func (o IndexOptions[V]) Compile[T any](selector Selector[T, V], routes ...Route[T, V]) (*IndexedProgram[T, V], error) {
	state, err := o.Compiler.start()
	if err != nil || o.MaxRoutes < 0 {
		return nil, ErrInvalidLimit
	}
	if selector == nil {
		return nil, ErrInvalidKey
	}
	if o.MaxRoutes > 0 && len(routes) > o.MaxRoutes {
		return nil, ErrTooManyRoutes
	}
	hint := o.IndexCapacity
	if hint == 0 {
		hint = min(state.remaining, 256)
	}
	hint = min(max(0, hint), len(routes), state.maxChains)
	p := &IndexedProgram[T, V]{
		selector:  selector,
		normalize: o.Normalize,
		dynamic:   !strictlyComparable(reflect.TypeFor[V]()),
		routes:    make(map[V]Program[T], hint),
	}
	var storage []compiledChain[T]
	for i, route := range routes {
		if len(route.Chains) == 0 {
			continue
		}
		value := route.Value
		if p.normalize != nil {
			value = p.normalize(value)
		}
		if p.dynamic && !hashable(value) || value != value {
			return nil, &CompileError{Chain: state.chains, Key: -1, Err: ErrInvalidRoute}
		}
		program, exists := p.routes[value]
		if exists && o.RejectDuplicates {
			return nil, &CompileError{Chain: state.chains, Key: -1, Err: ErrDuplicateRoute}
		}
		if !exists && hint > 0 && len(route.Chains) == 1 && len(route.Chains[0].Keys) > 0 && state.remaining > 0 {
			if len(storage) == 0 {
				storage = make([]compiledChain[T], min(hint, len(routes)-i, state.remaining))
			}
			program.chains, storage = storage[:0:1], storage[1:]
		}
		if err := state.compile(&program, route.Chains); err != nil {
			return nil, err
		}
		p.routes[value] = program
		p.maxMatches = max(p.maxMatches, program.MaxMatches())
		p.maxTrace = max(p.maxTrace, program.MaxTraceEntries())
	}
	if o.Missing != nil {
		var ok bool
		if p.missing, ok = p.lookup(*o.Missing); !ok {
			return nil, fmt.Errorf("%w: missing", ErrUnknownRoute)
		}
	}
	if o.Unknown != nil {
		var ok bool
		if p.unknown, ok = p.lookup(*o.Unknown); !ok {
			return nil, fmt.Errorf("%w: unknown", ErrUnknownRoute)
		}
	}
	return p, nil
}

func hashable(value any) bool {
	return value == nil || reflect.ValueOf(value).Comparable()
}

func (p *IndexedProgram[T, V]) lookup(value V) (Program[T], bool) {
	if p.normalize != nil {
		value = p.normalize(value)
	}
	if p.dynamic && !hashable(value) {
		return Program[T]{}, false
	}
	program, ok := p.routes[value]
	return program, ok
}

// Select returns the immutable program for input, including configured fallbacks.
// Use the returned value for route-specific sizing or multiple operations with
// one routing decision. An unhashable or NaN selection is treated as unknown.
// Nil receivers and empty indexes return an empty program without calling the selector.
func (p *IndexedProgram[T, V]) Select(input T) Program[T] {
	if p == nil || len(p.routes) == 0 {
		return Program[T]{}
	}
	value, present := p.selector(input)
	if !present {
		return p.missing
	}
	program, ok := p.lookup(value)
	if !ok {
		return p.unknown
	}
	return program
}

// Evaluate applies [Program.Evaluate] to the selected route.
// A nil receiver returns the fallback and [ErrNilProgram].
func (p *IndexedProgram[T, V]) Evaluate(input T, fallback Status) (Result, error) {
	if p == nil {
		return Result{Status: fallback, Chain: -1}, ErrNilProgram
	}
	program := p.Select(input)
	return program.Evaluate(input, fallback)
}

// AppendMatches applies [Program.AppendMatches] to the selected route.
// A nil receiver returns the unchanged destination and [ErrNilProgram].
func (p *IndexedProgram[T, V]) AppendMatches(dst []Result, input T) ([]Result, error) {
	if p == nil {
		return dst, ErrNilProgram
	}
	program := p.Select(input)
	return program.AppendMatches(dst, input)
}

// AppendTrace applies [Program.AppendTrace] to the selected route.
// The routing decision produces no trace entry. A nil receiver returns
// the fallback, the unchanged destination, and [ErrNilProgram].
func (p *IndexedProgram[T, V]) AppendTrace(dst []TraceEntry, input T, fallback Status) (Result, []TraceEntry, error) {
	if p == nil {
		return Result{Status: fallback, Chain: -1}, dst, ErrNilProgram
	}
	program := p.Select(input)
	return program.AppendTrace(dst, input, fallback)
}

// MaxMatches returns the largest [Program.MaxMatches] across routes,
// or zero for a nil receiver.
func (p *IndexedProgram[T, V]) MaxMatches() int {
	if p == nil {
		return 0
	}
	return p.maxMatches
}

// MaxTraceEntries returns the largest [Program.MaxTraceEntries] across routes,
// or zero for a nil receiver.
func (p *IndexedProgram[T, V]) MaxTraceEntries() int {
	if p == nil {
		return 0
	}
	return p.maxTrace
}
