package keycheck

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestSetKeys(t *testing.T) {
	type ID int
	for _, n := range []int{0, 1, 15, 16, 256} {
		values := make([]ID, n)
		for i := range values {
			values[i] = ID(i)
		}
		var calls int
		selectID := func(id ID) (ID, bool) {
			calls++
			return id, id >= 0
		}
		keys := []Key[ID]{InKey(selectID, values...), NotInKey(selectID, values...)}
		clear(values)
		for i, key := range keys {
			for range 2 {
				calls = 0
				program := MustCompile(Chain[ID]{Status: Success, Keys: []Key[ID]{key}})
				for j, id := range []ID{-1, 0, ID(n - 1), ID(n)} {
					got, err := program.Evaluate(id, None)
					want := id >= 0 && (int(id) < n) == (i == 0)
					if err != nil || got.Matched != want || calls != j+1 {
						t.Fatalf("size %d key %d id %d: Evaluate = %+v, %v, calls %d, want match %v and %d calls", n, i, id, got, err, calls, want, j+1)
					}
				}
			}
		}
	}
}

func TestSetKeyEquality(t *testing.T) {
	type label string
	name := func(v label) (label, bool) { return v, true }
	names := []label{"", "alpha", "beta", "gamma", "delta", "omega", "omega", "alpha"}
	assertKeyAllocations(t, InKey(name, names...), label(""), label("Gamma"))
	assertKeyAllocations(t, NotInKey(name, names...), label("Gamma"), label("omega"))
	assertKeyAllocations(t, InKey(name, "A", "B"), label("B"), label("b"))
	assertKeyAllocations(t, NotInKey(name, "A", "B"), label("b"), label("A"))

	pointers := make([]*int, 20)
	pointers[1] = new(7)
	pointer := func(v *int) (*int, bool) { return v, true }
	assertKeyMatch(t, InKey(pointer, pointers...), nil, true)
	assertKeyMatch(t, InKey(pointer, pointers...), pointers[1], true)
	assertKeyMatch(t, NotInKey(pointer, pointers...), new(7), true)

	number := func(v float64) (float64, bool) { return v, true }
	for _, n := range []int{3, 64} {
		values := make([]float64, n)
		values[0], values[1] = math.NaN(), math.Inf(1)
		assertKeyAllocations(t, InKey(number, values...), math.Copysign(0, -1), math.NaN())
		assertKeyAllocations(t, NotInKey(number, values...), math.NaN(), math.Inf(1))
	}
}

func TestSetOptionsEquality(t *testing.T) {
	left := func(present bool) (string, bool) { return "Ready", present }
	var calls []string
	options := SetOptions[string]{
		IndexThreshold: 1,
		Equal: func(selected, candidate string) bool {
			if selected != "Ready" {
				t.Fatalf("selected = %q", selected)
			}
			calls = append(calls, candidate)
			return strings.EqualFold(selected, candidate)
		},
	}
	values := []string{"pending", "ready", "skipped"}
	in := options.InKey(left, values...)
	out := options.NotInKey(left, values...)
	empty := options.NotInKey(left)
	options.Equal = nil
	clear(values)
	assertKeyMatch(t, in, false, false)
	assertKeyMatch(t, out, false, false)
	assertKeyMatch(t, empty, true, true)
	if len(calls) != 0 {
		t.Fatalf("compared missing value or empty set: %v", calls)
	}
	assertKeyMatch(t, in, true, true)
	assertKeyMatch(t, out, true, false)
	if !slices.Equal(calls, []string{"pending", "ready", "pending", "ready"}) {
		t.Fatalf("comparison order = %v", calls)
	}
	text := func(s string) (string, bool) { return s, true }
	folded := SetOptions[string]{Equal: strings.EqualFold}
	assertKeyAllocations(t, folded.InKey(text, "k", "S"), "K", "x")
	assertKeyAllocations(t, folded.NotInKey(text, "k", "S"), "x", "s")
}

func TestSetOptionsNormalize(t *testing.T) {
	left := func(v string) (string, bool) { return v, v != "" }
	for _, threshold := range []int{1, -1} {
		var calls atomic.Int64
		options := SetOptions[string]{
			IndexThreshold: threshold,
			Normalize: func(v string) string {
				calls.Add(1)
				return strings.ToLower(strings.TrimSpace(v))
			},
		}
		values := []string{"  Alpha", "beta ", "ALPHA"}
		key := options.InKey(left, values...)
		options.Normalize = nil
		values[1] = "changed"
		chain := Chain[string]{Status: Success, Mode: And, Keys: []Key[string]{key, key}}
		if _, err := (Compiler{MaxSetValues: 2}).Compile(chain); !errors.Is(err, ErrTooManySetValues) || calls.Load() != 0 {
			t.Fatalf("rejected set: error = %v, normalizations = %d", err, calls.Load())
		}
		const workers = 8
		var wg sync.WaitGroup
		for range workers {
			wg.Go(func() {
				program, err := Compile(chain)
				if err != nil {
					t.Error(err)
					return
				}
				for _, input := range []string{"", " BETA", "Alpha ", "changed"} {
					got, err := program.Evaluate(input, None)
					if err != nil || got.Matched != (input == " BETA" || input == "Alpha ") {
						t.Errorf("Evaluate(%q) = %+v, %v", input, got, err)
					}
				}
			})
		}
		wg.Wait()
		if want := int64(len(values) + 5*workers); calls.Load() != want {
			t.Fatalf("normalizations = %d, want %d", calls.Load(), want)
		}
		if !slices.Equal(values, []string{"  Alpha", "changed", "ALPHA"}) {
			t.Fatalf("normalization changed caller storage: %q", values)
		}
	}
}

func TestSetOptionsNormalizedEquality(t *testing.T) {
	left := func(v string) (string, bool) { return v, true }
	options := SetOptions[string]{Normalize: strings.TrimSpace, Equal: strings.EqualFold, IndexThreshold: 1}
	assertKeyAllocations(t, options.InKey(left, " beta "), "BETA ", "other")
	assertKeyAllocations(t, options.NotInKey(left, " beta "), "other", " BETA")
	options.Equal = nil
	assertKeyAllocations(t, options.NotInKey(left, " beta "), " BETA", "beta ")
}

func TestSetOptionsThreshold(t *testing.T) {
	for _, threshold := range []int{-1, 0, 1, 5, 6} {
		options := SetOptions[int]{IndexThreshold: threshold}
		if got := options.useIndex(5); got != (threshold == 1 || threshold == 5) {
			t.Fatalf("threshold %d indexed = %v", threshold, got)
		}
		left := func(i int) (int, bool) { return i, i >= 0 }
		assertKeyAllocations(t, options.InKey(left, 1, 2, 2, 3, 5), 2, 4)
		assertKeyAllocations(t, options.NotInKey(left, 1, 2, 2, 3, 5), 4, 5)
		assertKeyMatch(t, options.NotInKey(left, 1, 2, 2, 3, 5), -1, false)
	}
}

func TestSetOptionsIndexCapacity(t *testing.T) {
	type pair [2]int
	left := func(v pair) (pair, bool) { return v, true }
	values := make([]pair, 512)
	for i := range values {
		values[i] = pair{i, i + 1}
	}
	for _, hint := range []int{math.MinInt, 0, 1, len(values), math.MaxInt} {
		options := SetOptions[pair]{IndexCapacity: hint}
		assertKeyAllocations(t, options.InKey(left, values...), values[511], pair{})
		assertKeyAllocations(t, options.NotInKey(left, values...), pair{}, values[511])
	}
}

func TestSetKeyInterfaceEquality(t *testing.T) {
	values := make([]any, 16)
	values[0], values[1] = "first", []string{"second"}
	left := func(v any) (any, bool) { return v, true }
	assertKeyMatch(t, InKey(left, values...), "first", true)
	assertKeyMatch(t, InKey(left, values...), nil, true)
	assertKeyMatch[any](t, NotInKey(left, values...), []int{1}, true)
	forced := SetOptions[any]{IndexThreshold: 1}
	assertKeyMatch(t, forced.InKey(left, values...), "first", true)
	assertKeyMatch[any](t, forced.NotInKey(left, values...), []int{1}, true)
	program := MustCompile(Chain[any]{Status: Success, Keys: []Key[any]{InKey(left, values...)}})
	assertGenericPanic(t, func() { _, _ = program.Evaluate([]string{"second"}, None) })

	type record struct{ data [1]any }
	records := make([]record, 16)
	records[0].data[0] = []int{1}
	selectRecord := func(v record) (record, bool) { return v, true }
	key := NotInKey(selectRecord, records...)
	assertKeyMatch(t, key, record{}, false)
	nested := MustCompile(Chain[record]{Status: Success, Keys: []Key[record]{key}})
	assertGenericPanic(t, func() { _, _ = nested.Evaluate(records[0], None) })
}

func TestSetKeyLimits(t *testing.T) {
	left := func(i int) (int, bool) { return i, true }
	for _, build := range []func(Selector[int, int], ...int) Key[int]{InKey[int, int], NotInKey[int, int]} {
		for _, size := range []int{2, 128} {
			values := make([]int, size)
			if _, err := (Compiler{MaxSetValues: 1}).Compile(Chain[int]{Status: Success, Keys: []Key[int]{build(nil, values...)}}); !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("nil selector error = %v", err)
			}
			key := build(left, values...)
			chains := []Chain[int]{
				{Status: Success, Keys: []Key[int]{key}},
				{Status: Fail, Keys: []Key[int]{build(left), AtLeast(0, key), build(left)}},
			}
			for _, limit := range []int{size - 1, 2 * size, 2*size - 1, 0} {
				p, err := (Compiler{MaxSetValues: limit}).Compile(chains...)
				if limit == 0 || limit == 2*size {
					if err != nil || p == nil {
						t.Fatalf("size %d limit %d: Compile = %v, %v", size, limit, p, err)
					}
					continue
				}
				var index int
				if limit >= size {
					index = 1
				}
				location, ok := errors.AsType[*CompileError](err)
				if p != nil || !errors.Is(err, ErrTooManySetValues) || !ok || location.Chain != index || location.Key != index {
					t.Fatalf("size %d limit %d: Compile = %v, %v, want set error at chain %d key %d", size, limit, p, err, index, index)
				}
			}
		}
	}
}

func TestSetKeyConcurrentCompilation(t *testing.T) {
	values := make([]int, 256)
	for i := range values {
		values[i] = i
	}
	key := InKey(func(i int) (int, bool) { return i, true }, values...)
	chain := Chain[int]{Status: Success, Mode: And, Keys: []Key[int]{key, key}}
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			program, err := (Compiler{MaxSetValues: 2 * len(values)}).Compile(chain)
			if err != nil {
				t.Error(err)
				return
			}
			for i := range 512 {
				got, err := program.Evaluate(i, None)
				if err != nil || got.Matched != (i < len(values)) {
					t.Errorf("Evaluate(%d) = %+v, %v", i, got, err)
					return
				}
			}
		})
	}
	workers.Wait()
}

func FuzzSetKeys(f *testing.F) {
	f.Add([]byte{}, byte(1), true)
	f.Add([]byte{1, 2, 1}, byte(1), false)
	f.Add([]byte("sample repeated values"), byte('e'), true)
	f.Fuzz(func(t *testing.T, values []byte, input byte, present bool) {
		if len(values) > 1024 {
			return
		}
		left := func(v byte) (byte, bool) { return v, present }
		found := slices.Contains(values, input)
		assertKeyMatch(t, InKey(left, values...), input, present && found)
		assertKeyMatch(t, NotInKey(left, values...), input, present && !found)
	})
}

func BenchmarkSetKeys(b *testing.B) {
	left := func(i int) (int, bool) { return i, true }
	for _, n := range []int{4, 16, 256} {
		values := make([]int, n)
		for i := range values {
			values[i] = i
		}
		for _, kind := range []string{"InKey", "Any", "NotInKey", "All"} {
			build := func() Key[int] {
				switch kind {
				case "InKey":
					return InKey(left, values...)
				case "NotInKey":
					return NotInKey(left, values...)
				}
				op := EqualTo
				if kind == "All" {
					op = NotEqualTo
				}
				keys := make([]Key[int], n)
				for i, value := range values {
					keys[i] = IntKey(left, op, value)
				}
				if kind == "All" {
					return All(keys...)
				}
				return Any(keys...)
			}
			b.Run(fmt.Sprintf("n=%d/key=%s", n, kind), func(b *testing.B) {
				b.Run("build", func(b *testing.B) {
					b.ReportAllocs()
					for b.Loop() {
						MustCompile(Chain[int]{Status: Success, Keys: []Key[int]{build()}})
					}
				})
				program := benchmarkCompile(b, Or, []Key[int]{build()})
				negated := kind == "All" || kind == "NotInKey"
				b.Run("first", func(b *testing.B) { benchmarkEvaluate(b, program, 0, !negated) })
				b.Run("miss", func(b *testing.B) { benchmarkEvaluate(b, program, -1, negated) })
			})
		}
	}
}

// BenchmarkSetThreshold compares scans and indexed lookups with alternating hits and misses.
func BenchmarkSetThreshold(b *testing.B) {
	for _, size := range []int{4, 8, 16, 32, 64} {
		ints := make([]int, size)
		names := make([]string, size)
		numbers := make([]float64, size)
		for i := range size {
			ints[i], names[i], numbers[i] = i, fmt.Sprintf("sample%04d", i), float64(i)
		}
		b.Run(fmt.Sprintf("n=%d", size), func(b *testing.B) {
			b.Run("int", func(b *testing.B) { benchmarkSetThreshold(b, ints, -1) })
			b.Run("string", func(b *testing.B) { benchmarkSetThreshold(b, names, "sample9999") })
			b.Run("float", func(b *testing.B) { benchmarkSetThreshold(b, numbers, -1) })
		})
	}
}

func benchmarkSetThreshold[V comparable](b *testing.B, values []V, miss V) {
	left := func(v V) (V, bool) { return v, true }
	inputs := [...]V{miss, values[0], miss, values[len(values)-1]}
	for _, threshold := range []int{-1, 1} {
		lookup := "scan"
		if threshold == 1 {
			lookup = "index"
		}
		b.Run("lookup="+lookup, func(b *testing.B) {
			options := SetOptions[V]{IndexThreshold: threshold}
			program := benchmarkCompile(b, Or, []Key[V]{options.InKey(left, values...)})
			b.ReportAllocs()
			var i int
			for b.Loop() {
				got, err := program.Evaluate(inputs[i%len(inputs)], None)
				if err != nil || got.Matched != (i%2 == 1) {
					b.Fatalf("Evaluate at iteration %d = %+v, %v", i, got, err)
				}
				i++
			}
		})
	}
}

func BenchmarkSetIndexCapacity(b *testing.B) {
	left := func(i int) (int, bool) { return i, true }
	values := make([]int, 65536)
	for _, distinct := range []int{8, len(values)} {
		for i := range values {
			values[i] = i % distinct
		}
		for _, hint := range []int{0, len(values)} {
			b.Run(fmt.Sprintf("distinct=%d/capacity=%d", distinct, hint), func(b *testing.B) {
				options := SetOptions[int]{IndexCapacity: hint}
				b.ReportAllocs()
				for b.Loop() {
					MustCompile(Chain[int]{Status: Success, Keys: []Key[int]{options.InKey(left, values...)}})
				}
			})
		}
	}
}

func BenchmarkSetNormalize(b *testing.B) {
	left := func(s string) (string, bool) { return s, true }
	values := make([]string, 256)
	for i := range values {
		values[i] = fmt.Sprintf("SAMPLE%04d", i)
	}
	for _, kind := range []string{"normalized", "equal_fold"} {
		options := SetOptions[string]{Normalize: strings.ToLower}
		if kind == "equal_fold" {
			options = SetOptions[string]{Equal: strings.EqualFold}
		}
		b.Run(kind, func(b *testing.B) {
			b.Run("build", func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					MustCompile(Chain[string]{Status: Success, Keys: []Key[string]{options.InKey(left, values...)}})
				}
			})
			program := benchmarkCompile(b, Or, []Key[string]{options.InKey(left, values...)})
			b.Run("lowercase", func(b *testing.B) { benchmarkEvaluate(b, program, "sample0255", true) })
			b.Run("mixed", func(b *testing.B) { benchmarkEvaluate(b, program, "Sample0255", true) })
		})
	}
}
