package keycheck

import (
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
)

func TestCompilerGenericMethod(t *testing.T) {
	compiler := Compiler{MaxDepth: 2, MaxKeys: 3}
	integers, err := compiler.Compile(Chain[int64]{Status: Success, Keys: []Key[int64]{
		All(
			IntKey(func(value int64) (int64, bool) { return value, true }, GreaterThanOrEqualTo, 200),
			IntKey(func(value int64) (int64, bool) { return value, true }, LessThan, 300),
		),
	}})
	if err != nil {
		t.Fatal(err)
	}
	strings, err := compiler.Compile(Chain[string]{Status: Custom, Keys: []Key[string]{
		StringKey(func(value string) (string, bool) { return value, true }, MatchesRegex, `^ready-[0-9]+$`),
	}})
	if err != nil {
		t.Fatal(err)
	}
	empty, err := compiler.Compile[bool]()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := integers.Evaluate(204, None); err != nil || got != (Result{Status: Success, Matched: true, Chain: 0}) {
		t.Fatalf("integer program = %+v, %v", got, err)
	}
	if got, err := strings.Evaluate("ready-42", None); err != nil || got != (Result{Status: Custom, Matched: true, Chain: 0}) {
		t.Fatalf("string program = %+v, %v", got, err)
	}
	if got, err := empty.Evaluate(true, Ban); err != nil || got != (Result{Status: Ban, Chain: -1}) {
		t.Fatalf("empty program = %+v, %v", got, err)
	}
	if compiler != (Compiler{MaxDepth: 2, MaxKeys: 3}) {
		t.Fatalf("compilation mutated configuration: %+v", compiler)
	}
}

func TestCompilerRejectsNegativeLimits(t *testing.T) {
	for _, compiler := range []Compiler{
		{MaxDepth: -1}, {MaxKeys: -1}, {MaxDepth: -1, MaxKeys: -1}, {MaxChains: -1},
		{MaxPatternBytes: -1}, {MaxTotalPatternBytes: -1}, {MaxRegexCost: -1}, {MaxSetValues: -1},
	} {
		program, err := compiler.Compile[bool]()
		if program != nil || err != ErrInvalidLimit {
			t.Fatalf("compiler %+v: Compile = %v, %v; want nil, ErrInvalidLimit", compiler, program, err)
		}
	}
}

func assertCompilerFailure[T any](t *testing.T, c Compiler, want error, chain, key int, chains ...Chain[T]) {
	t.Helper()
	p, err := c.Compile(chains...)
	location, ok := errors.AsType[*CompileError](err)
	if p != nil || !errors.Is(err, want) || !ok || location.Chain != chain || location.Key != key {
		t.Fatalf("Compile = %v, %v, want nil, %v at chain %d key %d", p, err, want, chain, key)
	}
}

func TestCompilerChainLimit(t *testing.T) {
	empty := Chain[bool]{Status: None}
	chain := Chain[bool]{Status: Success, Keys: []Key[bool]{All[bool]()}}
	c := Compiler{MaxChains: 2}
	assertCompilerFailure(t, c, ErrTooManyChains, 2, -1, empty, chain, empty)
	if _, err := c.Compile(empty, chain); err != nil {
		t.Fatal(err)
	}
	if _, err := (Compiler{}).Compile(empty, chain, empty); err != nil {
		t.Fatal(err)
	}
}

// TestCompilerPatternBytes checks per-pattern and cumulative limits across shared keys.
func TestCompilerPatternBytes(t *testing.T) {
	const pattern = "K"
	bytes := func(s string) ([]byte, bool) { return []byte(s), true }
	first := StringKey(benchmarkString, Exists, "ignored")
	last := BytesKey(bytes, DoesNotExist, []byte("ignored"))
	empty := StringKey(benchmarkString, Contains, "")
	for _, tc := range []struct {
		key  Key[string]
		name string
	}{
		{name: "string", key: StringKey(benchmarkString, Contains, pattern)},
		{name: "string_bytes", key: StringKey(bytes, Contains, pattern)},
		{name: "folded_string_bytes", key: StringKey(bytes, Contains, pattern, IgnoreCase)},
		{name: "regex_string_bytes", key: StringKey(bytes, MatchesRegex, pattern)},
		{name: "bytes", key: BytesKey(bytes, DoesNotStartWith, []byte(pattern))},
		{name: "folded_string", key: StringKey(benchmarkString, EndsWith, pattern, IgnoreCase)},
		{name: "folded_bytes", key: BytesKey(bytes, EqualTo, []byte(pattern), IgnoreCase)},
		{name: "regex", key: StringKey(benchmarkString, MatchesRegex, pattern)},
		{name: "folded_regex", key: BytesKey(bytes, DoesNotMatchRegex, []byte(pattern), IgnoreCase)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shared := AtLeast(0, tc.key)
			chains := []Chain[string]{
				{Status: Success, Keys: []Key[string]{first, shared}},
				{Status: None},
				{Status: Fail, Keys: []Key[string]{last, shared, empty}},
			}
			assertCompilerFailure(t, Compiler{MaxPatternBytes: len(pattern) - 1}, ErrPatternTooLarge, 0, 1, chains...)
			for _, limit := range []int{len(pattern), 2*len(pattern) - 1} {
				assertCompilerFailure(t, Compiler{MaxTotalPatternBytes: limit}, ErrTooManyPatternBytes, 2, 1, chains...)
			}
			for _, c := range []Compiler{{}, {MaxPatternBytes: len(pattern), MaxTotalPatternBytes: 2 * len(pattern), MaxRegexCost: 1}} {
				if _, err := c.Compile(chains...); err != nil {
					t.Fatalf("compiler %+v: %v", c, err)
				}
			}
		})
	}
}

func TestCompilerPatternLimitsBeforeParsing(t *testing.T) {
	invalid := BytesKey(benchmarkBytes, MatchesRegex, []byte("(("), IgnoreCase)
	chain := Chain[[]byte]{Status: Success, Keys: []Key[[]byte]{invalid}}
	assertCompilerFailure(t, Compiler{MaxPatternBytes: 1}, ErrPatternTooLarge, 0, 0, chain)
	assertCompilerFailure(t, Compiler{MaxTotalPatternBytes: 1}, ErrTooManyPatternBytes, 0, 0, chain)
	assertCompilerFailure(t, Compiler{MaxPatternBytes: 2}, ErrInvalidPattern, 0, 0, chain)
}

func TestCompilerDepthLimit(t *testing.T) {
	leaf := CustomKey(func(bool) (bool, error) { return false, nil })
	chain := Chain[bool]{Status: Success, Keys: []Key[bool]{Not(leaf)}}
	for _, depth := range []int{1, 2} {
		compiler := Compiler{MaxDepth: depth}
		program, err := compiler.Compile(chain)
		if depth == 1 {
			if program != nil || !errors.Is(err, ErrNestingTooDeep) {
				t.Fatalf("depth 1: Compile = %v, %v", program, err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if got, err := program.Evaluate(false, None); err != nil || !got.Matched {
			t.Fatalf("depth 2 program = %+v, %v", got, err)
		}
	}
}

// TestCompilerExpandedKeyLimit checks how nested and shared groups consume the key budget.
func TestCompilerExpandedKeyLimit(t *testing.T) {
	leaf := CustomKey(func(bool) (bool, error) { return true, nil })
	group := All(leaf, leaf)
	for _, limit := range []int{2, 3} {
		compiler := Compiler{MaxKeys: limit}
		program, err := compiler.Compile(Chain[bool]{Status: Success, Keys: []Key[bool]{group}})
		if limit == 2 {
			if program != nil || !errors.Is(err, ErrTooManyKeys) {
				t.Fatalf("two-node limit: Compile = %v, %v", program, err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if got, err := program.Evaluate(false, None); err != nil || !got.Matched {
			t.Fatalf("three-node program = %+v, %v", got, err)
		}
	}
	for _, tt := range []struct {
		name   string
		chains []Chain[bool]
		limit  int
		chain  int
		key    int
	}{
		{name: "root_list_exceeds_budget", limit: 1, chains: []Chain[bool]{{Status: Success, Keys: []Key[bool]{leaf, leaf}}}, chain: 0, key: -1},
		{name: "later_root_list_exceeds_remaining", limit: 2, chains: []Chain[bool]{
			{Status: Success, Keys: []Key[bool]{leaf}},
			{Status: Custom, Keys: []Key[bool]{leaf, leaf}},
		}, chain: 1, key: -1},
		{name: "nested_expansion_across_chains", limit: 3, chains: []Chain[bool]{
			{Status: Success, Keys: []Key[bool]{leaf}},
			{Status: Custom, Keys: []Key[bool]{group}},
		}, chain: 1, key: 0},
		{name: "empty_chain_preserves_error_index", limit: 3, chains: []Chain[bool]{
			{Status: Success, Keys: []Key[bool]{group}},
			{Status: None},
			{Status: Custom, Keys: []Key[bool]{leaf}},
		}, chain: 2, key: -1},
		{name: "shared_group_counts_every_occurrence", limit: 5, chains: []Chain[bool]{
			{Status: Success, Keys: []Key[bool]{group, group}},
		}, chain: 0, key: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			assertCompilerFailure(t, Compiler{MaxKeys: tt.limit}, ErrTooManyKeys, tt.chain, tt.key, tt.chains...)
		})
	}
}

func TestCompilerDefaultLimits(t *testing.T) {
	var compiler Compiler
	leaf := CustomKey(func(bool) (bool, error) { return true, nil })
	key := leaf
	for range 63 {
		key = Not(key)
	}
	if _, err := compiler.Compile(Chain[bool]{Status: Success, Keys: []Key[bool]{key}}); err != nil {
		t.Fatalf("default depth 64 rejected: %v", err)
	}
	if program, err := compiler.Compile(Chain[bool]{Status: Success, Keys: []Key[bool]{Not(key)}}); program != nil || !errors.Is(err, ErrNestingTooDeep) {
		t.Fatalf("default depth 65: Compile = %v, %v", program, err)
	}
	keys := make([]Key[bool], 65537)
	for i := range keys {
		keys[i] = leaf
	}
	if _, err := compiler.Compile(Chain[bool]{Status: Success, Keys: keys[:65536]}); err != nil {
		t.Fatalf("default 65,536-key limit rejected: %v", err)
	}
	if program, err := compiler.Compile(Chain[bool]{Status: Success, Keys: keys}); program != nil || !errors.Is(err, ErrTooManyKeys) {
		t.Fatalf("default 65,537-key limit: Compile = %v, %v", program, err)
	}
	if compiler != (Compiler{}) {
		t.Fatalf("default configuration changed: %+v", compiler)
	}
}

func TestCompilerResetsBudgetAfterFailure(t *testing.T) {
	compiler := Compiler{MaxDepth: 2, MaxKeys: 3}
	leaf := CustomKey(func(bool) (bool, error) { return true, nil })
	for range 3 {
		if _, err := compiler.Compile(Chain[bool]{Status: Success, Keys: []Key[bool]{Not(Not(leaf))}}); !errors.Is(err, ErrNestingTooDeep) {
			t.Fatalf("expected failed depth-limited compile, got %v", err)
		}
		if _, err := compiler.Compile(Chain[bool]{Status: Success, Keys: []Key[bool]{All(leaf, leaf, leaf)}}); !errors.Is(err, ErrTooManyKeys) {
			t.Fatalf("expected failed node-limited compile, got %v", err)
		}
		program, err := compiler.Compile(Chain[bool]{Status: Success, Keys: []Key[bool]{All(leaf, leaf)}})
		if err != nil {
			t.Fatalf("previous failures consumed the next call's budget: %v", err)
		}
		if got, err := program.Evaluate(false, None); err != nil || !got.Matched {
			t.Fatalf("program after failure = %+v, %v", got, err)
		}
	}
}

func TestCompilerConcurrentCompilation(t *testing.T) {
	const pattern = `^ready-[0-9]+$`
	compiler := Compiler{
		MaxDepth: 2, MaxKeys: 3, MaxChains: 1, MaxRegexCost: 11,
		MaxPatternBytes: len(pattern) + 1, MaxTotalPatternBytes: 2 * len(pattern),
	}
	selector := func(value string) (string, bool) { return value, true }
	leaf := StringKey(selector, MatchesRegex, pattern)
	valid := Chain[string]{Status: Success, Keys: []Key[string]{All(leaf, leaf)}}
	invalid := Chain[string]{Status: Success, Keys: []Key[string]{All(leaf, leaf, leaf)}}
	overBudget := Chain[string]{Status: Success, Keys: []Key[string]{leaf, StringKey(selector, Contains, pattern+"x")}}
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			for range 25 {
				if _, err := compiler.Compile(invalid); !errors.Is(err, ErrTooManyKeys) {
					t.Errorf("invalid concurrent compile error = %v", err)
					return
				}
				if _, err := compiler.Compile(overBudget); !errors.Is(err, ErrTooManyPatternBytes) {
					t.Errorf("concurrent pattern budget error = %v", err)
					return
				}
				program, err := compiler.Compile(valid)
				if err != nil {
					t.Error(err)
					return
				}
				if got, err := program.Evaluate("ready-42", None); err != nil || !got.Matched {
					t.Errorf("concurrently compiled program = %+v, %v", got, err)
					return
				}
			}
		})
	}
	workers.Wait()
}

func TestProgramAppendCapacity(t *testing.T) {
	empty := Chain[bool]{Status: None}
	for _, p := range []*Program[bool]{nil, {}, MustCompile(empty)} {
		if p.MaxMatches() != 0 || p.MaxTraceEntries() != 0 {
			t.Fatalf("empty program bounds = %d, %d", p.MaxMatches(), p.MaxTraceEntries())
		}
	}
	leaf := BoolKey(func(v bool) (bool, bool) { return v, true }, Is, true)
	p := MustCompile(
		empty,
		Chain[bool]{Status: Success, Keys: []Key[bool]{All(leaf, Not(Not(leaf))), leaf}},
		empty,
		Chain[bool]{Status: Custom, Mode: And, Keys: []Key[bool]{All[bool](), leaf}},
	)
	if p.MaxMatches() != 2 || p.MaxTraceEntries() != 4 {
		t.Fatalf("bounds = %d, %d, want 2, 4", p.MaxMatches(), p.MaxTraceEntries())
	}
	matches := make([]Result, 1, 1+p.MaxMatches())
	trace := make([]TraceEntry, 1, 1+p.MaxTraceEntries())
	matches[0], trace[0] = Result{Chain: -1}, TraceEntry{Chain: -1}
	wantMatches := []Result{matches[0], {Chain: 1, Matched: true, Status: Success}, {Chain: 3, Matched: true, Status: Custom}}
	wantTrace := []TraceEntry{trace[0], {Chain: 1}, {Chain: 1, Key: 1}, {Chain: 3, Matched: true}, {Chain: 3, Key: 1}}
	if allocs := testing.AllocsPerRun(100, func() {
		got, err := p.AppendMatches(matches, true)
		if err != nil || !slices.Equal(got, wantMatches) || &got[0] != &matches[0] {
			t.Fatalf("AppendMatches = %+v, %v", got, err)
		}
		result, entries, err := p.AppendTrace(trace, false, None)
		if err != nil || result != (Result{Status: None, Chain: -1}) || !slices.Equal(entries, wantTrace) || &entries[0] != &trace[0] {
			t.Fatalf("AppendTrace = %+v, %+v, %v", result, entries, err)
		}
	}); allocs != 0 {
		t.Fatalf("preallocated append calls allocated %g times", allocs)
	}
}

func ExampleCompiler_Compile() {
	compiler := Compiler{MaxDepth: 2, MaxKeys: 3}
	selector := func(value int64) (int64, bool) { return value, true }
	program, err := compiler.Compile(Chain[int64]{Status: Success, Keys: []Key[int64]{
		All(IntKey(selector, GreaterThanOrEqualTo, 200), IntKey(selector, LessThan, 300)),
	}})
	if err != nil {
		panic(err)
	}
	result, err := program.Evaluate(204, None)
	if err != nil {
		panic(err)
	}
	fmt.Println(result.Status, result.Matched)
}
