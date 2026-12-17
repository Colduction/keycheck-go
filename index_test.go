package keycheck

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"testing"
)

// TestCompileIndexed checks snapshots, route ordering, and reuse of result and trace storage.
func TestCompileIndexed(t *testing.T) {
	var calls int
	selectID := func(id int) (int, bool) { calls++; return id, id >= 0 }
	miss := InKey(benchmarkID, 99)
	hit := NotInKey(benchmarkID, 99)
	skip := CustomKey(func(int) (bool, error) { t.Fatal("unrelated route reached"); return false, nil })
	first := []Chain[int]{
		{Status: None},
		{Status: Fail, Mode: And, Keys: []Key[int]{hit, miss, skip}},
	}
	routes := []Route[int, int]{
		On(0, first...),
		On(1, Chain[int]{Status: Fail, Keys: []Key[int]{skip}}),
		On(0, Chain[int]{Status: Success, Keys: []Key[int]{miss, All(hit, hit)}},
			Chain[int]{Status: Custom, Keys: []Key[int]{hit}}),
	}
	p, err := CompileIndexed(selectID, routes...)
	if err != nil || calls != 0 {
		t.Fatalf("CompileIndexed error %v, selector calls %d", err, calls)
	}
	first[1].Keys[0] = skip
	routes[2].Value = 2
	routes[2].Chains[0].Status = Fail
	if p.MaxMatches() != 3 || p.MaxTraceEntries() != 6 {
		t.Fatalf("maxima = %d, %d", p.MaxMatches(), p.MaxTraceEntries())
	}
	want := Result{Chain: 3, Status: Success, Matched: true}
	if got, evalErr := p.Evaluate(0, None); got != want || evalErr != nil || calls != 1 {
		t.Fatalf("Evaluate = %+v, %v, selector calls %d", got, evalErr, calls)
	}
	dst := make([]Result, 1, 1+p.MaxMatches())
	got, err := p.AppendMatches(dst, 0)
	if !slices.Equal(got, []Result{{}, want, {Status: Custom, Chain: 4, Matched: true}}) || err != nil || calls != 2 || &got[0] != &dst[0] {
		t.Fatalf("AppendMatches = %+v, %v, selector calls %d", got, err, calls)
	}
	trace := make([]TraceEntry, 1, 1+p.MaxTraceEntries())
	result, entries, err := p.AppendTrace(trace, 0, None)
	expected := []TraceEntry{{}, {Chain: 1, Matched: true}, {Chain: 1, Key: 1}, {Chain: 3}, {Chain: 3, Key: 1, Matched: true}}
	if result != want || !slices.Equal(entries, expected) || err != nil || calls != 3 || &entries[0] != &trace[0] {
		t.Fatalf("AppendTrace = %+v, %+v, %v, selector calls %d", result, entries, err, calls)
	}
	for _, id := range []int{2, -1} {
		result, entries, err = p.AppendTrace(trace, id, Invalid)
		if err != nil || result != (Result{Status: Invalid, Chain: -1}) || len(entries) != 1 {
			t.Fatalf("miss for %d = %+v, %+v, %v", id, result, entries, err)
		}
	}
	if calls != 5 {
		t.Fatalf("selector calls = %d", calls)
	}
}

// TestIndexOptions verifies normalized routes and snapshots of the fallback values.
func TestIndexOptions(t *testing.T) {
	selector := func(v string) (string, bool) { return v, v != "absent" }
	hit := All[string]()
	route := func(name string, status Status) Route[string, string] {
		return On(name, Chain[string]{Status: status, Keys: []Key[string]{hit}})
	}
	o := IndexOptions[string]{Normalize: strings.ToLower, Missing: new("MISSING"), Unknown: new("Unknown")}
	routes := []Route[string, string]{route("ready", Success), route("READY", Custom), route("Missing", Invalid), route("unknown", Fail), On("empty", Chain[string]{Status: Error})}
	p, err := o.Compile(selector, routes...)
	if err != nil {
		t.Fatal(err)
	}
	*o.Missing, *o.Unknown = "ready", "ready"
	o.Normalize = nil
	for input, want := range map[string]Result{
		"ReAdY":  {Chain: 0, Status: Success, Matched: true},
		"absent": {Chain: 2, Status: Invalid, Matched: true},
		"other":  {Chain: 3, Status: Fail, Matched: true},
		"EMPTY":  {Chain: -1, Status: None},
	} {
		got, evalErr := p.Evaluate(input, None)
		if got != want || evalErr != nil {
			t.Fatalf("%q = %+v, %v", input, got, evalErr)
		}
	}
	selected := p.Select("READY")
	if selected.MaxMatches() != 2 || selected.MaxTraceEntries() != 2 {
		t.Fatal("merged route size")
	}
	other := p.Select("other")
	if other.MaxMatches() != 1 || other.MaxTraceEntries() != 1 {
		t.Fatal("fallback route size")
	}
	matches, err := selected.AppendMatches(nil, "READY")
	if err != nil || len(matches) != 2 || matches[1].Status != Custom {
		t.Fatalf("merged matches = %v, %v", matches, err)
	}
}

// TestIndexValidation checks invalid limits, selectors, duplicate routes, and missing fallbacks.
func TestIndexValidation(t *testing.T) {
	chain := Chain[string]{Status: Success, Keys: []Key[string]{All[string]()}}
	routes := []Route[string, string]{On("ab", chain, chain), On("AB", chain)}
	for _, tc := range []struct {
		want    error
		options IndexOptions[string]
	}{
		{options: IndexOptions[string]{Compiler: Compiler{MaxKeys: -1}}, want: ErrInvalidLimit},
		{options: IndexOptions[string]{MaxRoutes: -1}, want: ErrInvalidLimit},
		{options: IndexOptions[string]{MaxRoutes: 1}, want: ErrTooManyRoutes},
		{options: IndexOptions[string]{Normalize: strings.ToLower, RejectDuplicates: true}, want: ErrDuplicateRoute},
		{options: IndexOptions[string]{Missing: new("other")}, want: ErrUnknownRoute},
		{options: IndexOptions[string]{Unknown: new("other")}, want: ErrUnknownRoute},
	} {
		p, err := tc.options.Compile(benchmarkString, routes...)
		if p != nil || !errors.Is(err, tc.want) {
			t.Fatalf("Compile = %v, %v, want %v", p, err, tc.want)
		}
	}
	if p, err := CompileIndexed(nil, routes...); p != nil || !errors.Is(err, ErrInvalidKey) {
		t.Fatal(err)
	}
	if _, err := (IndexOptions[string]{MaxRoutes: 2, RejectDuplicates: true}).Compile(benchmarkString, routes...); err != nil {
		t.Fatal(err)
	}
}

// TestIndexedBudgets checks that all routes share compilation limits.
func TestIndexedBudgets(t *testing.T) {
	first := Chain[string]{Status: Success, Keys: []Key[string]{StringKey(benchmarkString, MatchesRegex, "go"), InKey(benchmarkString, "go")}}
	second := Chain[string]{Status: Custom, Keys: []Key[string]{StringKey(benchmarkString, MatchesRegex, "go"), NotInKey(benchmarkString, "no")}}
	routes := []Route[string, string]{On("one", first), On("two", Chain[string]{Status: None}, second)}
	c := Compiler{MaxDepth: 1, MaxKeys: 4, MaxChains: 3, MaxRegexCost: 2, MaxTotalPatternBytes: 4, MaxSetValues: 2}
	if _, err := c.CompileIndexed(benchmarkString, routes...); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		want     error
		compiler Compiler
		key      int
	}{
		{compiler: Compiler{MaxChains: 2}, want: ErrTooManyChains, key: -1},
		{compiler: Compiler{MaxKeys: 3}, want: ErrTooManyKeys, key: -1},
		{compiler: Compiler{MaxTotalPatternBytes: 3}, want: ErrTooManyPatternBytes, key: 0},
		{compiler: Compiler{MaxSetValues: 1}, want: ErrTooManySetValues, key: 1},
	} {
		p, err := tc.compiler.CompileIndexed(benchmarkString, routes...)
		location, ok := errors.AsType[*CompileError](err)
		if p != nil || !errors.Is(err, tc.want) || !ok || location.Chain != 2 || location.Key != tc.key {
			t.Fatalf("CompileIndexed = %v, %v, want chain 2 key %d with %v", p, err, tc.key, tc.want)
		}
	}
	second.Keys[0] = StringKey(benchmarkString, MatchesRegex, "xy")
	if _, err := c.CompileIndexed(benchmarkString, routes...); !errors.Is(err, ErrRegexTooComplex) {
		t.Fatal(err)
	}
}

func TestIndexedDynamicValues(t *testing.T) {
	selector := func(v any) (any, bool) { return v, true }
	chain := Chain[any]{Status: Success, Keys: []Key[any]{All[any]()}}
	p, err := CompileIndexed(selector, On[any, any](nil, chain), On[any, any](0.0, chain))
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []any{nil, math.Copysign(0, -1)} {
		if result, err := p.Evaluate(input, None); err != nil || !result.Matched {
			t.Fatalf("Evaluate(%v) = %v, %v", input, result, err)
		}
	}
	for _, input := range []any{math.NaN(), []int{1}, [1]any{[]int{1}}} {
		if result, err := p.Evaluate(input, None); err != nil || result.Matched {
			t.Fatalf("Evaluate(%v) = %v, %v", input, result, err)
		}
		if bad, err := CompileIndexed(selector, On(input, chain)); bad != nil || !errors.Is(err, ErrInvalidRoute) {
			t.Fatalf("CompileIndexed(%v) = %v, %v", input, bad, err)
		}
	}
}

func TestIndexedErrors(t *testing.T) {
	failure := errors.New("failed")
	match := Chain[int]{Status: Success, Keys: []Key[int]{All[int]()}}
	failed := Chain[int]{Status: Fail, Keys: []Key[int]{Any[int](), Not(CustomKey(func(int) (bool, error) { return false, failure }))}}
	p, err := CompileIndexed(benchmarkID, On(0, match), On(1, failed), On(0, failed))
	if err != nil {
		t.Fatal(err)
	}
	matches, err := p.AppendMatches(nil, 0)
	location, ok := errors.AsType[*EvalError](err)
	if !ok || location.Chain != 2 || location.Key != 1 || !errors.Is(err, failure) || len(matches) != 1 {
		t.Fatalf("matches = %+v, %v", matches, err)
	}
	result, trace, err := p.AppendTrace(nil, 1, Invalid)
	if result != (Result{Status: Invalid, Chain: -1}) || len(trace) != 2 || trace[1].Chain != 1 || trace[1].Key != 1 || !errors.Is(trace[1].Err, failure) || !errors.Is(err, failure) {
		t.Fatalf("trace = %+v, %+v, %v", result, trace, err)
	}
}

func TestIndexedZeroAndNil(t *testing.T) {
	empty, err := CompileIndexed(func(v int) (int, bool) { t.Fatal("selector called"); return v, true }, On[int](0))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []*IndexedProgram[int, int]{nil, {}, empty} {
		var want error
		if p == nil {
			want = ErrNilProgram
		}
		fallback := Result{Status: Invalid, Chain: -1}
		got, err := p.Evaluate(0, Invalid)
		if got != fallback || err != want || p.MaxMatches() != 0 || p.MaxTraceEntries() != 0 {
			t.Fatalf("Evaluate = %v, %v", got, err)
		}
		if got, err := p.AppendMatches(nil, 0); got != nil || err != want {
			t.Fatalf("AppendMatches = %v, %v", got, err)
		}
		if got, trace, err := p.AppendTrace(nil, 0, Invalid); got != fallback || trace != nil || err != want {
			t.Fatalf("AppendTrace = %v, %v, %v", got, trace, err)
		}
	}
}

func benchmarkID(value int) (int, bool) { return value, true }

func TestIndexedConcurrent(t *testing.T) {
	p, err := CompileIndexed(benchmarkID, On(0, Chain[int]{Status: Success, Keys: []Key[int]{InKey(benchmarkID, 0)}}))
	if err != nil {
		t.Fatal(err)
	}
	evaluate := func() {
		var matches [1]Result
		var entries [1]TraceEntry
		for i := range 2 {
			got, err := p.Evaluate(i, None)
			all, matchErr := p.AppendMatches(matches[:0], i)
			traced, trace, traceErr := p.AppendTrace(entries[:0], i, None)
			if err != nil || matchErr != nil || traceErr != nil || got != traced || got.Matched != (i == 0) || len(all) != 1-i || len(trace) != 1-i {
				t.Errorf("inconsistent results for %d, got %v, %d matches, %d trace entries", i, got, len(all), len(trace))
			}
		}
	}
	if n := testing.AllocsPerRun(1000, evaluate); n != 0 {
		t.Fatalf("allocations = %g", n)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 100 {
				evaluate()
			}
		})
	}
	wg.Wait()
}

func FuzzIndexed(f *testing.F) {
	f.Add([]byte{0, 4, 8, 12, 0, 3, 5, 1}, byte(0), 0)
	f.Add([]byte{4, 5, 6, 7, 8, 9, 10}, byte(2), -1)
	f.Add([]byte{}, byte(1), math.MaxInt)
	f.Fuzz(func(t *testing.T, data []byte, input byte, hint int) {
		if len(data) > 512 {
			return
		}
		var routes []Route[byte, byte]
		var matches []Result
		var trace []TraceEntry
		want := Result{Status: None, Chain: -1}
		for i, v := range data {
			chain := Chain[byte]{Status: Success}
			matched := v&4 != 0
			if v&8 == 0 {
				chain.Keys = []Key[byte]{CustomKey(func(byte) (bool, error) { return matched, nil })}
				if v%4 == input {
					if !want.Matched {
						trace = append(trace, TraceEntry{Chain: i, Matched: matched})
					}
					if matched {
						matches = append(matches, Result{Status: Success, Chain: i, Matched: true})
						want = matches[0]
					}
				}
			}
			routes = append(routes, On(v%4, chain))
		}
		options := IndexOptions[byte]{IndexCapacity: hint}
		p, err := options.Compile(func(v byte) (byte, bool) { return v, true }, routes...)
		if err != nil {
			t.Fatal(err)
		}
		got, err := p.Evaluate(input, None)
		if got != want || err != nil {
			t.Fatalf("Evaluate = %+v, %v, want %+v", got, err, want)
		}
		all, err := p.AppendMatches(nil, input)
		if err != nil || !slices.Equal(all, matches) || len(all) > p.MaxMatches() {
			t.Fatalf("AppendMatches = %+v, %v, want %+v", all, err, matches)
		}
		got, entries, err := p.AppendTrace(nil, input, None)
		if err != nil || got != want || !slices.Equal(entries, trace) || len(entries) > p.MaxTraceEntries() {
			t.Fatalf("AppendTrace = %+v, %v, want %+v", entries, err, trace)
		}
	})
}

func BenchmarkIndexed(b *testing.B) {
	for _, n := range []int{4, 64, 4096} {
		routes := make([]Route[int, int], n)
		chains := make([]Chain[int], n)
		hit := All[int]()
		for i := range chains {
			routes[i] = On(i, Chain[int]{Status: Success, Keys: []Key[int]{hit}})
			chains[i] = Chain[int]{Status: Success, Mode: And, Keys: []Key[int]{IntKey(benchmarkID, EqualTo, i), hit}}
		}
		index, err := CompileIndexed(benchmarkID, routes...)
		if err != nil {
			b.Fatal(err)
		}
		linear := MustCompile(chains...)
		b.Run(fmt.Sprintf("chains=%d", n), func(b *testing.B) {
			b.Run("compile", func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					if _, err := CompileIndexed(benchmarkID, routes...); err != nil {
						b.Fatal(err)
					}
				}
			})
			b.Run("compile_sized", func(b *testing.B) {
				options := IndexOptions[int]{IndexCapacity: n}
				b.ReportAllocs()
				for b.Loop() {
					if _, err := options.Compile(benchmarkID, routes...); err != nil {
						b.Fatal(err)
					}
				}
			})
			for _, input := range []int{0, n - 1, -1} {
				b.Run(fmt.Sprintf("input=%d/index", input), func(b *testing.B) {
					b.ReportAllocs()
					for b.Loop() {
						if got, err := index.Evaluate(input, None); err != nil || got.Chain != input {
							b.Fatal(got, err)
						}
					}
				})
				b.Run(fmt.Sprintf("input=%d/linear", input), func(b *testing.B) {
					b.ReportAllocs()
					for b.Loop() {
						if got, err := linear.Evaluate(input, None); err != nil || got.Chain != input {
							b.Fatal(got, err)
						}
					}
				})
			}
		})
	}
}

func BenchmarkIndexedServices(b *testing.B) {
	routes := make([]Route[int, int], 4096)
	for id := range routes {
		routes[id] = On(id, Chain[int]{Status: Success, Mode: And, Keys: []Key[int]{
			StringKey(func(int) (string, bool) { return "service-42", true }, StartsWith, "Service-", IgnoreCase),
			StringKey(func(int) (string, bool) { return "Running", true }, MatchesRegex, "ready|running|done", IgnoreCase),
		}})
	}
	options := IndexOptions[int]{
		Compiler:         Compiler{MaxChains: len(routes), MaxKeys: 2 * len(routes), MaxPatternBytes: 32, MaxTotalPatternBytes: 32 * len(routes), MaxRegexCost: 64},
		IndexCapacity:    len(routes),
		MaxRoutes:        len(routes),
		RejectDuplicates: true,
	}
	p, err := options.Compile(benchmarkID, routes...)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		var i int
		for pb.Next() {
			input := [...]int{0, 2048, 4095, -1}[i%4]
			result, err := p.Evaluate(input, None)
			if err != nil || result.Chain != input || result.Matched != (input >= 0) {
				b.Errorf("Evaluate(%d) = %+v, %v", input, result, err)
				return
			}
			i++
		}
	})
}
