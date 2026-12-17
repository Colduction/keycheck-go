package keycheck

import (
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
)

func TestEvaluateOrderAndShortCircuit(t *testing.T) {
	for _, test := range []struct {
		name        string
		mode        Mode
		first, want bool
		calls       int
	}{
		{"or first", Or, true, true, 1},
		{"or last", Or, false, true, 2},
		{"and first", And, false, false, 1},
		{"and all", And, true, true, 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls int
			program, err := Compile(
				Chain[int]{Status: Invalid, Mode: And},
				Chain[int]{Status: Success, Mode: test.mode, Keys: []Key[int]{
					CustomKey(func(int) (bool, error) { calls++; return test.first, nil }),
					CustomKey(func(int) (bool, error) { calls++; return true, nil }),
				}},
				Chain[int]{Status: Fail, Keys: []Key[int]{CustomKey(func(int) (bool, error) {
					if test.want {
						t.Fatal("evaluated a chain after the first match")
					}
					return false, nil
				})}},
			)
			if err != nil {
				t.Fatal(err)
			}
			got, err := program.Evaluate(0, None)
			want := Result{Status: None, Chain: -1}
			if test.want {
				want = Result{Status: Success, Matched: true, Chain: 1}
			}
			if got != want || err != nil || calls != test.calls {
				t.Fatalf("Evaluate = %+v, %v, calls %d; want %+v, nil, calls %d", got, err, calls, want, test.calls)
			}
		})
	}
}

// TestCompileRejectsInvalidConfiguration verifies the reported chain, key, and error.
func TestCompileRejectsInvalidConfiguration(t *testing.T) {
	for _, test := range []struct {
		err   error
		name  string
		chain Chain[int]
		key   int
	}{
		{name: "mode", chain: Chain[int]{Status: Success, Mode: Mode(255)}, err: ErrInvalidMode, key: -1},
		{name: "status", chain: Chain[int]{}, err: ErrInvalidStatus, key: -1},
		{name: "zero key", chain: Chain[int]{Status: Success, Keys: []Key[int]{{}}}, err: ErrInvalidKey, key: 0},
		{name: "nil callback", chain: Chain[int]{Status: Success, Keys: []Key[int]{CustomKey[int](nil)}}, err: ErrInvalidKey, key: 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			program, err := Compile(Chain[int]{Status: None}, test.chain)
			var location *CompileError
			if program != nil || !errors.Is(err, test.err) || !errors.As(err, &location) {
				t.Fatalf("Compile = %v, %v; want nil, %v", program, err, test.err)
			}
			if location.Chain != 1 || location.Key != test.key || location.Error() == "" {
				t.Fatalf("wrong error location: %+v", location)
			}
		})
	}
}

// TestEvaluateFallbackAndEmptyChains checks fallback status for empty and nil programs.
func TestEvaluateFallbackAndEmptyChains(t *testing.T) {
	program, err := Compile(Chain[int]{Status: Success, Mode: And}, Chain[int]{Status: Fail, Mode: Or})
	if err != nil {
		t.Fatal(err)
	}
	empty, err := Compile[int]()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []*Program[int]{program, new(Program[int]), empty} {
		for _, fallback := range []Status{None, Ban, "previous", ""} {
			got, evalErr := p.Evaluate(0, fallback)
			if got != (Result{Status: fallback, Chain: -1}) || evalErr != nil {
				t.Fatalf("Evaluate = %+v, %v", got, evalErr)
			}
		}
	}
	var nilProgram *Program[int]
	got, err := nilProgram.Evaluate(0, Retry)
	if got != (Result{Status: Retry, Chain: -1}) || !errors.Is(err, ErrNilProgram) {
		t.Fatalf("nil Evaluate = %+v, %v", got, err)
	}
}

func TestEvaluateCustomError(t *testing.T) {
	broken := errors.New("custom failure")
	for _, mode := range []Mode{Or, And} {
		for _, matched := range []bool{false, true} {
			program, err := Compile(Chain[int]{Status: None}, Chain[int]{Status: Success, Mode: mode, Keys: []Key[int]{
				CustomKey(func(int) (bool, error) { return mode == And, nil }),
				CustomKey(func(int) (bool, error) { return matched, broken }),
				CustomKey(func(int) (bool, error) { t.Fatal("called after error"); return true, nil }),
			}})
			if err != nil {
				t.Fatal(err)
			}
			got, err := program.Evaluate(0, None)
			var location *EvalError
			if got != (Result{Status: None, Chain: -1}) || !errors.Is(err, broken) || !errors.As(err, &location) {
				t.Fatalf("Evaluate = %+v, %v", got, err)
			}
			if location.Chain != 1 || location.Key != 1 || location.Error() == "" {
				t.Fatalf("wrong error location: %+v", location)
			}
		}
	}
}

func TestEvaluateSkippedErrors(t *testing.T) {
	for _, mode := range []Mode{Or, And} {
		program, err := Compile(Chain[int]{Status: Success, Mode: mode, Keys: []Key[int]{
			CustomKey(func(int) (bool, error) { return mode == Or, nil }),
			CustomKey(func(int) (bool, error) { return false, errors.New("unreached") }),
		}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := program.Evaluate(0, None); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCompileSnapshotsConfiguration(t *testing.T) {
	chains := []Chain[int]{{Status: Success, Keys: []Key[int]{CustomKey(func(int) (bool, error) { return true, nil })}}}
	program, err := Compile(chains...)
	if err != nil {
		t.Fatal(err)
	}
	chains[0].Status = Fail
	chains[0].Mode = And
	chains[0].Keys[0] = CustomKey(func(int) (bool, error) { return false, nil })
	got, err := program.Evaluate(0, None)
	if got != (Result{Status: Success, Matched: true, Chain: 0}) || err != nil {
		t.Fatalf("configuration mutation changed result: %+v, %v", got, err)
	}
}

func TestProgramConcurrentPublication(t *testing.T) {
	selector := func(value int64) (int64, bool) { return value, true }
	first, err := Compile(Chain[int64]{Status: Success, Keys: []Key[int64]{IntKey(selector, EqualTo, 42)}})
	if err != nil {
		t.Fatal(err)
	}
	second, err := Compile(Chain[int64]{Status: Status("ready"), Keys: []Key[int64]{IntKey(selector, EqualTo, 42)}})
	if err != nil {
		t.Fatal(err)
	}
	var current atomic.Pointer[Program[int64]]
	current.Store(first)
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			for range 1000 {
				got, err := current.Load().Evaluate(42, None)
				if err != nil || !got.Matched || (got.Status != Success && got.Status != "ready") {
					t.Errorf("concurrent Evaluate = %+v, %v", got, err)
					return
				}
			}
		})
	}
	for range 1000 {
		current.Store(second)
		current.Store(first)
	}
	workers.Wait()
}

func TestCompileRegexReuse(t *testing.T) {
	var c compiler
	first, err := c.regexTest("ready[0-9]+", false)
	if err != nil {
		t.Fatal(err)
	}
	second, err := c.regexTest("ready[0-9]+", false)
	if err != nil || first.regex == nil || first.regex != second.regex {
		t.Fatalf("identical patterns were not shared: %v", err)
	}
	folded, err := c.regexTest("ready[0-9]+", true)
	if err != nil || folded.regex == first.regex {
		t.Fatalf("different patterns shared an expression: %v", err)
	}
	inline, err := c.regexTest("(?i)ready[0-9]+", false)
	if err != nil || inline.regex != folded.regex {
		t.Fatalf("equivalent case-insensitive patterns were not shared: %v", err)
	}
	if _, err := c.regexTest("(", false); !errors.Is(err, ErrInvalidPattern) {
		t.Fatalf("invalid pattern error = %v; want ErrInvalidPattern", err)
	}
}

func TestCompileExpandedKeyLimit(t *testing.T) {
	key := CustomKey(func(bool) (bool, error) { return true, nil })
	for range 16 {
		key = All(key, key)
	}
	program, err := Compile(Chain[bool]{Status: Success, Keys: []Key[bool]{key}})
	if program != nil || !errors.Is(err, ErrTooManyKeys) {
		t.Fatalf("Compile expanded group = %v, %v; want ErrTooManyKeys", program, err)
	}
}

func TestCompileChainStorage(t *testing.T) {
	first := CustomKey(func(int) (bool, error) { return false, nil })
	last := CustomKey(func(int) (bool, error) { return true, nil })
	keys := make([]Key[int], defaultMaxKeys)
	for i := range keys {
		keys[i] = first
	}
	program, err := (Compiler{MaxKeys: len(keys) + 1}).Compile(
		Chain[int]{Status: Fail, Keys: keys},
		Chain[int]{Status: None},
		Chain[int]{Status: Success, Keys: []Key[int]{last}},
	)
	if err != nil {
		t.Fatal(err)
	}
	keys[0] = last
	if got, err := program.Evaluate(0, None); got != (Result{Status: Success, Matched: true, Chain: 2}) || err != nil {
		t.Fatalf("Evaluate = %+v, %v", got, err)
	}
}

func TestAppendMatchesMultiKeyError(t *testing.T) {
	failure := errors.New("stop")
	for _, mode := range []Mode{Or, And} {
		next := CustomKey(func(int) (bool, error) { return mode == And, nil })
		stop := CustomKey(func(int) (bool, error) { return mode == Or, nil })
		predicate := CustomKey(func(int) (bool, error) { return true, failure })
		first := MustCompile(Chain[int]{Status: Fail, Mode: mode, Keys: []Key[int]{predicate, stop}})
		got, err := first.AppendMatches(nil, 0)
		location, ok := errors.AsType[*EvalError](err)
		if got != nil || !ok || !errors.Is(err, failure) || location.Chain != 0 || location.Key != 0 {
			t.Fatalf("mode %d: first key failure = %+v, %v", mode, got, err)
		}
		program := MustCompile(
			Chain[int]{Status: None},
			Chain[int]{Status: Success, Mode: mode, Keys: []Key[int]{next, stop}},
			Chain[int]{Status: Fail, Mode: mode, Keys: []Key[int]{next, predicate}},
			Chain[int]{Status: Invalid, Keys: []Key[int]{stop}},
		)
		got, err = program.AppendMatches([]Result{{Status: Custom}}, 0)
		want := []Result{{Status: Custom}}
		if mode == Or {
			want = append(want, Result{Status: Success, Matched: true, Chain: 1})
		}
		location, ok = errors.AsType[*EvalError](err)
		if !slices.Equal(got, want) || !ok || !errors.Is(err, failure) || location.Chain != 2 || location.Key != 1 {
			t.Fatalf("mode %d: AppendMatches = %+v, %v", mode, got, err)
		}
	}
}

func TestCompileStatusRange(t *testing.T) {
	selector := func(value int64) (int64, bool) { return value, true }
	program, err := Compile(Chain[int64]{Status: Success, Mode: And, Keys: []Key[int64]{
		IntKey(selector, GreaterThanOrEqualTo, 200), IntKey(selector, LessThan, 300),
	}})
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []int64{199, 200, 204, 299, 300} {
		want := Result{Status: None, Chain: -1}
		if input >= 200 && input < 300 {
			want = Result{Status: Success, Matched: true, Chain: 0}
		}
		if got, err := program.Evaluate(input, None); err != nil || got != want {
			t.Fatalf("Evaluate(%d) = %+v, %v, want %+v", input, got, err, want)
		}
	}
}

func BenchmarkCompileChains(b *testing.B) {
	key := CustomKey(func(int) (bool, error) { return true, nil })
	for _, size := range []int{1, 128, 4096} {
		b.Run(fmt.Sprintf("chains=%d", size), func(b *testing.B) {
			chains := make([]Chain[int], size)
			for i := range chains {
				chains[i] = Chain[int]{Status: Success, Keys: []Key[int]{key}}
			}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := Compile(chains...); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkBuildProgram(b *testing.B) {
	const n = 4096
	selector := func(value int) (int, bool) { return value, true }
	for _, scenario := range []string{"shared", "unique", "mixed"} {
		b.Run(scenario, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				switch scenario {
				case "shared":
					key := IntKey(selector, EqualTo, 0)
					keys := make([]Key[int], n)
					for i := range keys {
						keys[i] = key
					}
					MustCompile(Chain[int]{Status: Success, Keys: keys})
				case "unique":
					keys := make([]Key[int], n)
					for i := range keys {
						keys[i] = IntKey(selector, EqualTo, i)
					}
					MustCompile(Chain[int]{Status: Success, Keys: keys})
				case "mixed":
					benchmarkServiceProgram()
				}
			}
		})
	}
}

func benchmarkServiceProgram() *Program[int] {
	chains := make([]Chain[int], 4096)
	for i := range chains {
		chains[i] = Chain[int]{Status: Success, Mode: And, Keys: []Key[int]{
			IntKey(func(id int) (int, bool) { return id, true }, EqualTo, i),
			StringKey(func(int) (string, bool) { return "service-42", true }, StartsWith, "Service-", IgnoreCase),
			StringKey(func(int) (string, bool) { return "Running", true }, MatchesRegex, "ready|running|done", IgnoreCase),
		}}
	}
	return MustCompile(chains...)
}

func BenchmarkEvaluateLargeProgram(b *testing.B) {
	program := benchmarkServiceProgram()
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		var i int
		for pb.Next() {
			input := [...]int{0, 2048, 4095, -1}[i%4]
			result, err := program.Evaluate(input, None)
			if err != nil || result.Chain != input || result.Matched != (input >= 0) {
				b.Errorf("Evaluate(%d) = %+v, %v", input, result, err)
				return
			}
			i++
		}
	})
}

func FuzzEvaluateChains(f *testing.F) {
	f.Add([]byte{0, 3, 0, 1, 0, 1, 2, 1, 1})
	f.Add([]byte{1, 0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1024 {
			return
		}
		var chains []Chain[bool]
		var expected []Result
		var trace []TraceEntry
		want := Result{Status: None, Chain: -1}
		for offset := 0; offset+2 <= len(data); {
			mode := Mode(data[offset] & 1)
			count := int(data[offset+1] % 16)
			offset += 2
			count = min(count, len(data)-offset)
			chain := Chain[bool]{Status: Status(fmt.Sprintf("chain-%d", len(chains))), Mode: mode}
			matches := mode == And && count > 0
			for i, value := range data[offset : offset+count] {
				ok := value&1 != 0
				if !want.Matched && matches == (mode == And) {
					trace = append(trace, TraceEntry{Chain: len(chains), Key: i, Matched: ok})
				}
				chain.Keys = append(chain.Keys, CustomKey(func(bool) (bool, error) { return ok, nil }))
				if mode == Or {
					matches = matches || ok
				} else {
					matches = matches && ok
				}
			}
			if matches {
				result := Result{Status: chain.Status, Matched: true, Chain: len(chains)}
				expected = append(expected, result)
				if !want.Matched {
					want = result
				}
			}
			chains = append(chains, chain)
			offset += count
		}
		program, err := Compile(chains...)
		if err != nil {
			t.Fatal(err)
		}
		got, err := program.Evaluate(false, None)
		if got != want || err != nil {
			t.Fatalf("Evaluate = %+v, %v; want %+v", got, err, want)
		}
		all, err := program.AppendMatches(nil, false)
		if err != nil || !slices.Equal(all, expected) {
			t.Fatalf("AppendMatches = %+v, %v; want %+v", all, err, expected)
		}
		got, entries, err := program.AppendTrace(nil, false, None)
		if err != nil || got != want || !slices.Equal(entries, trace) {
			t.Fatalf("AppendTrace = %+v, %+v, %v; want %+v, %+v", got, entries, err, want, trace)
		}
	})
}

func ExampleCompile() {
	selector := func(value int64) (int64, bool) { return value, true }
	program, err := Compile(Chain[int64]{Status: Success, Mode: And, Keys: []Key[int64]{
		IntKey(selector, GreaterThanOrEqualTo, 200), IntKey(selector, LessThan, 300),
	}})
	if err != nil {
		panic(err)
	}
	result, err := program.Evaluate(204, None)
	if err != nil {
		panic(err)
	}
	fmt.Println(result.Status, result.Matched, result.Chain)
}
