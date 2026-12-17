package keycheck

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"sync"
	"testing"
)

func TestSharedTextPlans(t *testing.T) {
	selector := func(value string) (string, bool) { return value, true }
	bytes := func(value string) ([]byte, bool) { return []byte(value), true }
	for _, pattern := range []string{"key", "Key", "σ", "\xff", ""} {
		for _, first := range []Operator{EqualTo, StartsWith, EndsWith, Contains} {
			program := MustCompile(Chain[string]{Status: Success, Mode: And, Keys: []Key[string]{
				StringKey(selector, first, pattern, IgnoreCase),
				BytesKey(bytes, Contains, []byte(pattern), IgnoreCase),
				StringKey(selector, EqualTo, pattern, IgnoreCase),
			}})
			if got, err := program.Evaluate(pattern, None); err != nil || !got.Matched {
				t.Fatalf("pattern %q, first operator %v: got %+v, %v", pattern, first, got, err)
			}
		}
	}
	for _, pattern := range []string{"alpha|beta", "(?i)alpha|beta", "alpha", "(?i)alpha"} {
		program := MustCompile(
			Chain[string]{Status: Success, Keys: []Key[string]{StringKey(selector, MatchesRegex, pattern)}},
			Chain[string]{Status: Fail, Keys: []Key[string]{BytesKey(bytes, DoesNotMatchRegex, []byte(pattern))}},
		)
		re := regexp.MustCompile(pattern)
		for _, input := range []string{"ALPHA", "alpha", "Beta", "beta", ""} {
			matches, err := program.AppendMatches(nil, input)
			if err != nil || len(matches) != 1 || (matches[0].Status == Success) != re.MatchString(input) {
				t.Fatalf("pattern %q, input %q: matches = %v, %v", pattern, input, matches, err)
			}
		}
	}
}

// BenchmarkCompileTextPlans measures compilation with repeated text patterns.
func BenchmarkCompileTextPlans(b *testing.B) {
	for _, tc := range []struct {
		key  Key[string]
		name string
	}{
		{name: "comparison", key: StringKey(benchmarkString, EqualTo, "ready", IgnoreCase)},
		{name: "contains", key: StringKey(benchmarkString, Contains, strings.Repeat("data", 32), IgnoreCase)},
		{name: "alternation", key: StringKey(benchmarkString, MatchesRegex, "ready|done|waiting")},
		{name: "folded_alternation", key: StringKey(benchmarkString, MatchesRegex, "ready|done|waiting", IgnoreCase)},
	} {
		for _, n := range []int{1, 128} {
			b.Run(fmt.Sprintf("%s/keys=%d", tc.name, n), func(b *testing.B) {
				chain := Chain[string]{Status: Success, Keys: make([]Key[string], n)}
				for i := range chain.Keys {
					chain.Keys[i] = tc.key
				}
				b.ReportAllocs()
				for b.Loop() {
					if _, err := Compile(chain); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

// TestStringKeyAndBytesKey checks text comparisons across all selector and pattern combinations.
func TestStringKeyAndBytesKey(t *testing.T) {
	tests := []struct {
		name  string
		left  string
		right string
		op    Operator
		want  bool
	}{
		{"equal", "alpha", "alpha", EqualTo, true},
		{"unequal", "alpha", "beta", EqualTo, false},
		{"case_sensitive_equal", "Alpha", "alpha", EqualTo, false},
		{"not_equal", "alpha", "beta", NotEqualTo, true},
		{"not_equal_same", "alpha", "alpha", NotEqualTo, false},
		{"contains", "alpha beta", "beta", Contains, true},
		{"contains_missing", "alpha beta", "gamma", Contains, false},
		{"case_sensitive_contains", "Alpha", "alpha", Contains, false},
		{"contains_empty", "", "", Contains, true},
		{"does_not_contain", "alpha", "beta", DoesNotContain, true},
		{"does_not_contain_present", "alpha", "alpha", DoesNotContain, false},
		{"does_not_contain_empty", "alpha", "", DoesNotContain, false},
		{"empty_exists", "", "ignored", Exists, true},
		{"empty_does_not_exist", "", "ignored", DoesNotExist, false},
		{"regex_search", "prefix123suffix", `[0-9]+`, MatchesRegex, true},
		{"regex_anchors", "prefix123suffix", `^[0-9]+$`, MatchesRegex, false},
		{"regex_case_sensitive", "ALPHA", `alpha`, MatchesRegex, false},
		{"regex_case_insensitive", "ALPHA", `(?i)alpha`, MatchesRegex, true},
		{"regex_multiline", "alpha\nbeta", `(?m)^beta$`, MatchesRegex, true},
		{"regex_dot_default", "alpha\nbeta", `alpha.beta`, MatchesRegex, false},
		{"regex_dot_all", "alpha\nbeta", `(?s)alpha.beta`, MatchesRegex, true},
		{"regex_empty", "", ``, MatchesRegex, true},
		{"regex_unicode", "αβγ", `^\p{Greek}+$`, MatchesRegex, true},
		{"regex_negative", "alpha", `[0-9]+`, DoesNotMatchRegex, true},
		{"regex_negative_match", "alpha123", `[0-9]+`, DoesNotMatchRegex, false},
		{"regex_negative_empty", "alpha", ``, DoesNotMatchRegex, false},
		{"binary_equal", "\xff\x00", "\xff\x00", EqualTo, true},
		{"binary_contains", "a\xff\x00z", "\xff\x00", Contains, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertKeyMatch(t, StringKey(benchmarkString, tt.op, tt.right), tt.left, tt.want)
			assertKeyMatch(t, StringKey(benchmarkBytes, tt.op, tt.right), []byte(tt.left), tt.want)
			assertKeyMatch(t, BytesKey(benchmarkBytes, tt.op, []byte(tt.right)), []byte(tt.left), tt.want)
		})
	}
}

// TestIntKey checks integer comparisons including the signed limits.
func TestIntKey(t *testing.T) {
	tests := []struct {
		name  string
		left  int64
		right int64
		op    Operator
		want  bool
	}{
		{"equal", -4, -4, EqualTo, true},
		{"unequal", -4, 4, EqualTo, false},
		{"not_equal", -4, 4, NotEqualTo, true},
		{"not_equal_same", -4, -4, NotEqualTo, false},
		{"less", -4, 0, LessThan, true},
		{"less_equal_values", 4, 4, LessThan, false},
		{"less_or_equal", 4, 4, LessThanOrEqualTo, true},
		{"less_or_equal_greater", 5, 4, LessThanOrEqualTo, false},
		{"greater", 4, -4, GreaterThan, true},
		{"greater_equal_values", 4, 4, GreaterThan, false},
		{"greater_or_equal", 4, 4, GreaterThanOrEqualTo, true},
		{"greater_or_equal_less", -4, 4, GreaterThanOrEqualTo, false},
		{"minimum", math.MinInt64, math.MaxInt64, LessThan, true},
		{"maximum", math.MaxInt64, math.MinInt64, GreaterThan, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertKeyMatch(t, IntKey(func(n int64) (int64, bool) { return n, true }, tt.op, tt.right), tt.left, tt.want)
		})
	}
}

// TestFloatKey checks ordered comparisons and special floating-point values.
func TestFloatKey(t *testing.T) {
	tests := []struct {
		name  string
		left  float64
		right float64
		op    Operator
		want  bool
	}{
		{"equal", 1.25, 1.25, EqualTo, true},
		{"unequal", 1.25, 1.5, EqualTo, false},
		{"not_equal", 1.25, 1.5, NotEqualTo, true},
		{"not_equal_same", 1.25, 1.25, NotEqualTo, false},
		{"less", -1.25, 0, LessThan, true},
		{"less_equal_values", 1.25, 1.25, LessThan, false},
		{"less_or_equal", 1.25, 1.25, LessThanOrEqualTo, true},
		{"less_or_equal_greater", 1.5, 1.25, LessThanOrEqualTo, false},
		{"greater", 1.25, -1.25, GreaterThan, true},
		{"greater_equal_values", 1.25, 1.25, GreaterThan, false},
		{"greater_or_equal", 1.25, 1.25, GreaterThanOrEqualTo, true},
		{"greater_or_equal_less", -1.25, 1.25, GreaterThanOrEqualTo, false},
		{"positive_infinity_equal", math.Inf(1), math.Inf(1), EqualTo, true},
		{"positive_infinity_not_equal", math.Inf(1), math.Inf(1), NotEqualTo, false},
		{"negative_infinity", math.Inf(-1), -math.MaxFloat64, LessThan, true},
		{"infinity_order", math.Inf(1), math.Inf(-1), GreaterThan, true},
		{"nan_equal", math.NaN(), math.NaN(), EqualTo, false},
		{"nan_not_equal", math.NaN(), math.NaN(), NotEqualTo, true},
		{"nan_less", math.NaN(), 0, LessThan, false},
		{"nan_less_or_equal", math.NaN(), 0, LessThanOrEqualTo, false},
		{"nan_greater", math.NaN(), 0, GreaterThan, false},
		{"nan_greater_or_equal", math.NaN(), 0, GreaterThanOrEqualTo, false},
		{"subnormal_unequal", math.SmallestNonzeroFloat64, 0, EqualTo, false},
		{"subnormal_not_equal", math.SmallestNonzeroFloat64, 0, NotEqualTo, true},
		{"signed_zero_equal", math.Copysign(0, -1), 0, EqualTo, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertKeyMatch(t, FloatKey(func(n float64) (float64, bool) { return n, true }, tt.op, tt.right), tt.left, tt.want)
		})
	}
}

func TestBoolKey(t *testing.T) {
	for _, right := range []bool{false, true} {
		assertKeyMatch(t, BoolKey(func(v bool) (bool, bool) { return v, true }, Is, right), right, true)
		assertKeyMatch(t, BoolKey(func(v bool) (bool, bool) { return v, true }, Is, right), !right, false)
		assertKeyMatch(t, BoolKey(func(v bool) (bool, bool) { return v, true }, IsNot, right), right, false)
		assertKeyMatch(t, BoolKey(func(v bool) (bool, bool) { return v, true }, IsNot, right), !right, true)
	}
}

// TestListKey checks whole-element membership and presence for nil and empty lists.
func TestListKey(t *testing.T) {
	tests := []struct {
		name  string
		right string
		left  []string
		op    Operator
		want  bool
	}{
		{name: "contains", op: Contains, left: []string{"alpha", "beta"}, right: "beta", want: true},
		{name: "missing", op: Contains, left: []string{"alpha", "beta"}, right: "gamma", want: false},
		{name: "whole_elements", op: Contains, left: []string{"alpha beta"}, right: "beta", want: false},
		{name: "case_sensitive", op: Contains, left: []string{"Alpha"}, right: "alpha", want: false},
		{name: "empty_element", op: Contains, left: []string{""}, right: "", want: true},
		{name: "not_contains", op: DoesNotContain, left: []string{"alpha"}, right: "beta", want: true},
		{name: "not_contains_match", op: DoesNotContain, left: []string{"alpha"}, right: "alpha", want: false},
		{name: "nil_exists", op: Exists, left: nil, right: "ignored", want: true},
		{name: "nil_does_not_exist", op: DoesNotExist, left: nil, right: "ignored", want: false},
		{name: "nil_contains_empty", op: Contains, left: nil, right: "", want: false},
		{name: "nil_not_contains", op: DoesNotContain, left: nil, right: "", want: true},
		{name: "empty_exists", op: Exists, left: []string{}, right: "ignored", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertKeyMatch(t, ListKey(func(v []string) ([]string, bool) { return v, true }, tt.op, tt.right), tt.left, tt.want)
		})
	}
}

// TestDictionaryKey checks key and value membership independently of map presence.
func TestDictionaryKey(t *testing.T) {
	tests := []struct {
		left  map[string]string
		name  string
		right string
		op    Operator
		want  bool
	}{
		{name: "has_key", op: HasKey, left: map[string]string{"alpha": "one"}, right: "alpha", want: true},
		{name: "has_key_empty_value", op: HasKey, left: map[string]string{"alpha": ""}, right: "alpha", want: true},
		{name: "missing_key", op: HasKey, left: map[string]string{"alpha": "one"}, right: "beta", want: false},
		{name: "case_sensitive_key", op: HasKey, left: map[string]string{"Alpha": "one"}, right: "alpha", want: false},
		{name: "not_has_key", op: DoesNotHaveKey, left: map[string]string{"alpha": "one"}, right: "beta", want: true},
		{name: "not_has_key_present", op: DoesNotHaveKey, left: map[string]string{"alpha": ""}, right: "alpha", want: false},
		{name: "has_value", op: HasValue, left: map[string]string{"alpha": "one", "beta": "two"}, right: "two", want: true},
		{name: "missing_value", op: HasValue, left: map[string]string{"alpha": "one"}, right: "two", want: false},
		{name: "whole_value", op: HasValue, left: map[string]string{"alpha": "one two"}, right: "one", want: false},
		{name: "case_sensitive_value", op: HasValue, left: map[string]string{"alpha": "One"}, right: "one", want: false},
		{name: "has_empty_value", op: HasValue, left: map[string]string{"alpha": ""}, right: "", want: true},
		{name: "not_has_value", op: DoesNotHaveValue, left: map[string]string{"alpha": "one"}, right: "two", want: true},
		{name: "not_has_value_present", op: DoesNotHaveValue, left: map[string]string{"alpha": "one"}, right: "one", want: false},
		{name: "nil_exists", op: Exists, left: nil, right: "ignored", want: true},
		{name: "nil_does_not_exist", op: DoesNotExist, left: nil, right: "ignored", want: false},
		{name: "nil_has_key", op: HasKey, left: nil, right: "", want: false},
		{name: "nil_not_has_key", op: DoesNotHaveKey, left: nil, right: "", want: true},
		{name: "nil_has_value", op: HasValue, left: nil, right: "", want: false},
		{name: "nil_not_has_value", op: DoesNotHaveValue, left: nil, right: "", want: true},
		{name: "empty_exists", op: Exists, left: map[string]string{}, right: "ignored", want: true},
		{name: "existence_is_not_membership", op: Exists, left: map[string]string{"alpha": "one"}, right: "missing", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertKeyMatch(t, DictionaryKey(func(v map[string]string) (map[string]string, bool) { return v, true }, tt.op, tt.right), tt.left, tt.want)
		})
	}
}

func TestKeysMissingValues(t *testing.T) {
	for _, op := range []Operator{EqualTo, NotEqualTo, Contains, DoesNotContain, Exists, DoesNotExist, MatchesRegex, DoesNotMatchRegex} {
		assertKeyMatch(t, StringKey(func(bool) (string, bool) { return "value", false }, op, "value"), false, op == DoesNotExist)
		assertKeyMatch(t, BytesKey(func(bool) ([]byte, bool) { return []byte("value"), false }, op, []byte("value")), false, op == DoesNotExist)
	}
	for _, op := range []Operator{EqualTo, NotEqualTo, LessThan, LessThanOrEqualTo, GreaterThan, GreaterThanOrEqualTo} {
		assertKeyMatch(t, IntKey(func(bool) (int64, bool) { return 1, false }, op, 2), false, false)
		assertKeyMatch(t, FloatKey(func(bool) (float64, bool) { return 1, false }, op, 2), false, false)
	}
	for _, op := range []Operator{Is, IsNot} {
		assertKeyMatch(t, BoolKey(func(bool) (bool, bool) { return false, false }, op, true), false, false)
	}
	for _, op := range []Operator{Contains, DoesNotContain, Exists, DoesNotExist} {
		assertKeyMatch(t, ListKey(func(bool) ([]string, bool) { return nil, false }, op, "value"), false, op == DoesNotExist)
	}
	for _, op := range []Operator{HasKey, DoesNotHaveKey, HasValue, DoesNotHaveValue, Exists, DoesNotExist} {
		assertKeyMatch(t, DictionaryKey(func(bool) (map[string]string, bool) { return nil, false }, op, "value"), false, op == DoesNotExist)
	}
}

func TestBytesKeyPresentNil(t *testing.T) {
	for _, tt := range []struct {
		op   Operator
		want bool
	}{
		{EqualTo, true},
		{NotEqualTo, false},
		{Contains, true},
		{DoesNotContain, false},
		{Exists, true},
		{DoesNotExist, false},
		{MatchesRegex, true},
		{DoesNotMatchRegex, false},
	} {
		assertKeyMatch(t, BytesKey(func(bool) ([]byte, bool) { return nil, true }, tt.op, nil), true, tt.want)
	}
}

// TestKeysInvalidConfiguration verifies nil selectors and unsupported key configurations.
func TestKeysInvalidConfiguration(t *testing.T) {
	tests := []struct {
		want error
		key  Key[bool]
		name string
	}{
		{name: "string_nil_selector", key: StringKey[bool, string](nil, EqualTo, ""), want: ErrInvalidKey},
		{name: "bytes_nil_selector", key: BytesKey[bool, []byte](nil, EqualTo, nil), want: ErrInvalidKey},
		{name: "int_nil_selector", key: IntKey[bool](nil, EqualTo, 0), want: ErrInvalidKey},
		{name: "float_nil_selector", key: FloatKey[bool, float64](nil, EqualTo, 0), want: ErrInvalidKey},
		{name: "bool_nil_selector", key: BoolKey[bool](nil, Is, false), want: ErrInvalidKey},
		{name: "list_nil_selector", key: ListKey[bool, []string](nil, Contains, ""), want: ErrInvalidKey},
		{name: "dictionary_nil_selector", key: DictionaryKey[bool, map[string]string](nil, HasKey, ""), want: ErrInvalidKey},
		{name: "string_invalid_operator", key: StringKey(func(bool) (string, bool) { return "", true }, GreaterThan, ""), want: ErrInvalidOperator},
		{name: "bytes_invalid_operator", key: BytesKey(func(bool) ([]byte, bool) { return nil, true }, HasKey, nil), want: ErrInvalidOperator},
		{name: "int_invalid_operator", key: IntKey(func(bool) (int64, bool) { return 0, true }, Exists, 0), want: ErrInvalidOperator},
		{name: "float_invalid_operator", key: FloatKey(func(bool) (float64, bool) { return 0, true }, Contains, 0), want: ErrInvalidOperator},
		{name: "bool_invalid_operator", key: BoolKey(func(bool) (bool, bool) { return false, true }, EqualTo, false), want: ErrInvalidOperator},
		{name: "list_invalid_operator", key: ListKey(func(bool) ([]string, bool) { return nil, true }, EqualTo, ""), want: ErrInvalidOperator},
		{name: "dictionary_invalid_operator", key: DictionaryKey(func(bool) (map[string]string, bool) { return nil, true }, Contains, ""), want: ErrInvalidOperator},
		{name: "unknown_operator", key: StringKey(func(bool) (string, bool) { return "", true }, Operator(255), ""), want: ErrInvalidOperator},
		{name: "string_invalid_regex", key: StringKey(func(bool) (string, bool) { return "", true }, MatchesRegex, "["), want: ErrInvalidPattern},
		{name: "bytes_invalid_regex", key: BytesKey(func(bool) ([]byte, bool) { return nil, true }, DoesNotMatchRegex, []byte("[")), want: ErrInvalidPattern},
		{name: "unsupported_lookahead", key: StringKey(func(bool) (string, bool) { return "", true }, MatchesRegex, "a(?=b)"), want: ErrInvalidPattern},
		{name: "unsupported_backreference", key: StringKey(func(bool) (string, bool) { return "", true }, MatchesRegex, `(a)\1`), want: ErrInvalidPattern},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Compile(Chain[bool]{Status: Success, Keys: []Key[bool]{tt.key}})
			if !errors.Is(err, tt.want) {
				t.Fatalf("Compile error = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestBytesKeyOwnsExpectedValue(t *testing.T) {
	for _, op := range []Operator{EqualTo, Contains, MatchesRegex} {
		right := []byte("token")
		key := BytesKey(func(b []byte) ([]byte, bool) { return b, true }, op, right)
		right[0] = 'b'
		program, err := Compile(Chain[[]byte]{Status: Success, Keys: []Key[[]byte]{key}})
		if err != nil {
			t.Fatal(err)
		}
		right[1] = 'r'
		for _, input := range []string{"token", "broken"} {
			result, err := program.Evaluate([]byte(input), Status("fallback"))
			if err != nil || result.Matched != (input == "token") {
				t.Fatalf("operator %v, input %q: result = %+v, error = %v", op, input, result, err)
			}
		}
		assertKeyMatch(t, key, []byte("token"), true)
	}
}

func TestKeysAllocations(t *testing.T) {
	t.Run("string", func(t *testing.T) {
		key := StringKey(func(value string) (string, bool) { return value, true }, Contains, "ready")
		assertKeyAllocations(t, key, "service ready", "service pending")
	})
	t.Run("bytes", func(t *testing.T) {
		key := BytesKey(func(value []byte) ([]byte, bool) { return value, true }, Contains, []byte("ready"))
		assertKeyAllocations(t, key, []byte("service ready"), []byte("service pending"))
	})
	t.Run("integer", func(t *testing.T) {
		key := IntKey(func(value int64) (int64, bool) { return value, true }, GreaterThanOrEqualTo, 200)
		assertKeyAllocations(t, key, int64(204), int64(199))
	})
	t.Run("float", func(t *testing.T) {
		key := FloatKey(func(value float64) (float64, bool) { return value, true }, LessThan, 1.5)
		assertKeyAllocations(t, key, 1.25, 1.75)
	})
	t.Run("boolean", func(t *testing.T) {
		key := BoolKey(func(value bool) (bool, bool) { return value, true }, Is, true)
		assertKeyAllocations(t, key, true, false)
	})
	t.Run("list", func(t *testing.T) {
		key := ListKey(func(value []string) ([]string, bool) { return value, true }, Contains, "ready")
		assertKeyAllocations(t, key, []string{"pending", "ready"}, []string{"pending", "waiting"})
	})
	t.Run("dictionary_key", func(t *testing.T) {
		key := DictionaryKey(func(value map[string]string) (map[string]string, bool) { return value, true }, HasKey, "state")
		assertKeyAllocations(t, key, map[string]string{"state": "ready"}, map[string]string{"other": "ready"})
	})
	t.Run("dictionary_value", func(t *testing.T) {
		key := DictionaryKey(func(value map[string]string) (map[string]string, bool) { return value, true }, HasValue, "ready")
		assertKeyAllocations(t, key, map[string]string{"first": "pending", "second": "ready"}, map[string]string{"first": "pending", "second": "waiting"})
	})
	t.Run("multiple_chains_all_miss", func(t *testing.T) {
		selector := func(value int64) (int64, bool) { return value, true }
		chains := make([]Chain[int64], 16)
		for i := range chains {
			chains[i] = Chain[int64]{Status: Success, Keys: []Key[int64]{IntKey(selector, EqualTo, int64(i))}}
		}
		program, err := Compile(chains...)
		if err != nil {
			t.Fatal(err)
		}
		if got := testing.AllocsPerRun(1000, func() {
			result, err := program.Evaluate(100, None)
			if err != nil || result != (Result{Status: None, Chain: -1}) {
				t.Fatalf("Evaluate = %+v, %v; want fallback", result, err)
			}
		}); got != 0 {
			t.Fatalf("all-miss evaluation allocated %g times; want 0", got)
		}
	})
}

func TestRegexKeysWarmAllocations(t *testing.T) {
	t.Run("string", func(t *testing.T) {
		key := StringKey(func(value string) (string, bool) { return value, true }, MatchesRegex, `^ready-[0-9]+$`)
		assertKeyAllocations(t, key, "ready-123", "ready-no")
	})
	t.Run("bytes", func(t *testing.T) {
		key := BytesKey(func(value []byte) ([]byte, bool) { return value, true }, MatchesRegex, []byte(`^ready-[0-9]+$`))
		assertKeyAllocations(t, key, []byte("ready-123"), []byte("ready-no"))
	})
}

// TestKeysConcurrentEvaluation checks a shared program against independently failing keys.
func TestKeysConcurrentEvaluation(t *testing.T) {
	type input struct {
		dictionary map[string]string
		text       string
		body       []byte
		list       []string
		integer    int64
		float      float64
		boolean    bool
	}
	program, err := Compile(Chain[input]{Status: Success, Mode: And, Keys: []Key[input]{
		StringKey(func(value input) (string, bool) { return value.text, true }, MatchesRegex, `^[a-z]+-[0-9]+$`),
		BytesKey(func(value input) ([]byte, bool) { return value.body, true }, MatchesRegex, []byte(`^[a-z]+-[0-9]+$`)),
		IntKey(func(value input) (int64, bool) { return value.integer, true }, EqualTo, 204),
		FloatKey(func(value input) (float64, bool) { return value.float, true }, LessThan, 1.5),
		BoolKey(func(value input) (bool, bool) { return value.boolean, true }, Is, true),
		ListKey(func(value input) ([]string, bool) { return value.list, true }, Contains, "ready"),
		DictionaryKey(func(value input) (map[string]string, bool) { return value.dictionary, true }, HasValue, "ready"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	var inputs [8]input
	for i := range inputs {
		inputs[i] = input{
			text: "ready-42", body: []byte("ready-42"), integer: 204, float: 1.25, boolean: true,
			list: []string{"pending", "ready"}, dictionary: map[string]string{"first": "pending", "second": "ready"},
		}
	}
	inputs[1].text = "not-ready"
	inputs[2].body = []byte("not-ready")
	inputs[3].integer = 503
	inputs[4].float = 1.75
	inputs[5].boolean = false
	inputs[6].list = []string{"pending"}
	inputs[7].dictionary = map[string]string{"state": "pending"}
	var workers sync.WaitGroup
	for range 16 {
		workers.Go(func() {
			for range 100 {
				for i, value := range inputs {
					want := Result{Status: None, Chain: -1}
					if i == 0 {
						want = Result{Status: Success, Matched: true, Chain: 0}
					}
					result, err := program.Evaluate(value, None)
					if err != nil || result != want {
						t.Errorf("input %d: Evaluate = %+v, %v; want %+v", i, result, err, want)
						return
					}
				}
			}
		})
	}
	workers.Wait()
}

// FuzzStringAndBytesKeys compares text keys with standard library operations and checks presence rules.
func FuzzStringAndBytesKeys(f *testing.F) {
	f.Add([]byte("service ready"), []byte("ready"), uint8(2), true)
	f.Add([]byte("service ready"), []byte("pending"), uint8(3), false)
	f.Add([]byte(nil), []byte(nil), uint8(0), true)
	f.Add([]byte{}, []byte{}, uint8(5), false)
	f.Add([]byte{0xff, 0, 'x'}, []byte{0xff, 0}, uint8(2), true)
	f.Add([]byte{0xff, 0, 'x'}, []byte(`^.*$`), uint8(6), true)
	f.Add([]byte("READY\n123"), []byte(`(?ims)^ready.[0-9]+$`), uint8(6), true)
	f.Add([]byte("ready"), []byte(`[`), uint8(6), true)
	f.Add([]byte("ready"), []byte(`(?=ready)`), uint8(7), false)
	f.Add([]byte("ready"), []byte{0xff}, uint8(6), true)
	f.Fuzz(func(t *testing.T, data, right []byte, operation uint8, present bool) {
		if len(data) > 512 || len(right) > 64 {
			return
		}
		operators := [...]Operator{EqualTo, NotEqualTo, Contains, DoesNotContain, Exists, DoesNotExist, MatchesRegex, DoesNotMatchRegex}
		op := operators[int(operation)%len(operators)]
		text, target := string(data), string(right)
		stringProgram, stringErr := Compile(Chain[string]{Status: Success, Keys: []Key[string]{
			StringKey(func(value string) (string, bool) { return value, present }, op, target),
		}})
		selectBytes := func(value []byte) ([]byte, bool) { return value, present }
		bytesProgram, bytesErr := Compile(Chain[[]byte]{Status: Success, Keys: []Key[[]byte]{
			BytesKey(selectBytes, op, right),
		}})
		var expression *regexp.Regexp
		if op == MatchesRegex || op == DoesNotMatchRegex {
			var err error
			expression, err = regexp.Compile(target)
			if err != nil {
				if stringProgram != nil || bytesProgram != nil || !errors.Is(stringErr, ErrInvalidPattern) || !errors.Is(bytesErr, ErrInvalidPattern) {
					t.Fatalf("invalid pattern accepted: string error %v, bytes error %v", stringErr, bytesErr)
				}
				return
			}
		}
		if stringErr != nil || bytesErr != nil {
			t.Fatalf("Compile: string error %v, bytes error %v", stringErr, bytesErr)
		}
		want := op == DoesNotExist && !present
		if present {
			switch op {
			case EqualTo:
				want = text == target
			case NotEqualTo:
				want = text != target
			case Contains:
				want = strings.Contains(text, target)
			case DoesNotContain:
				want = !strings.Contains(text, target)
			case Exists:
				want = true
			case MatchesRegex:
				want = expression.MatchString(text)
			case DoesNotMatchRegex:
				want = !expression.MatchString(text)
			}
		}
		assertKeyMatch(t, StringKey(selectBytes, op, target), data, want)
		stringResult, stringErr := stringProgram.Evaluate(text, None)
		bytesResult, bytesErr := bytesProgram.Evaluate(data, None)
		wantResult := Result{Status: None, Chain: -1}
		if want {
			wantResult = Result{Status: Success, Matched: true, Chain: 0}
		}
		if stringErr != nil || bytesErr != nil || stringResult != wantResult || bytesResult != wantResult {
			t.Fatalf("operator %v, present %v: string %+v, %v; bytes %+v, %v; want %+v", op, present, stringResult, stringErr, bytesResult, bytesErr, wantResult)
		}
	})
}

func assertKeyAllocations[T any](t *testing.T, key Key[T], match, miss T) {
	t.Helper()
	program, err := Compile(Chain[T]{Status: Success, Keys: []Key[T]{key}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name  string
		input T
		want  Result
	}{
		{"match", match, Result{Status: Success, Matched: true, Chain: 0}},
		{"miss", miss, Result{Status: None, Chain: -1}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := testing.AllocsPerRun(1000, func() {
				result, err := program.Evaluate(tt.input, None)
				if err != nil || result != tt.want {
					t.Fatalf("Evaluate = %+v, %v; want %+v", result, err, tt.want)
				}
			}); got != 0 {
				t.Fatalf("Evaluate allocated %g times; want 0", got)
			}
		})
	}
}

func assertKeyMatch[T any](t *testing.T, key Key[T], input T, want bool) {
	t.Helper()
	program, err := Compile(Chain[T]{Status: Success, Keys: []Key[T]{key}})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	result, err := program.Evaluate(input, Status("fallback"))
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if result.Matched != want {
		t.Fatalf("Matched = %v, want %v (input %v)", result.Matched, want, input)
	}
	wantStatus := Status("fallback")
	if want {
		wantStatus = Success
	}
	if result.Status != wantStatus {
		t.Fatalf("Status = %v, want %v", result.Status, wantStatus)
	}
}
