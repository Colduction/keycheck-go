package keycheck

import (
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"regexp"
	"regexp/syntax"
	"strings"
	"testing"
)

// TestRegexCostLimit checks that compilation charges the full expression before simplification.
func TestRegexCostLimit(t *testing.T) {
	for _, tc := range []struct {
		pattern string
		cost    int
	}{
		{"", 1},
		{`π界`, 2},
		{`[a-z0-9]`, 4},
		{`^(.+)\b$`, 7},
		{`ab|cd|ef`, 8},
		{`a?b*`, 5},
		{`.*ready.*`, 11},
		{`(?:ab){2,4}`, 10},
		{`(?:ab){2,}`, 5},
		{`(?:ab){0,}`, 4},
		{`(?:ab){0,1000}`, 3000},
		{`(?:[a-z](ab){3}){2}`, 28},
		{`(?:\p{L}(abc){1000}){0}`, 1},
		{`^(?:green){1000}$`, 5002},
	} {
		t.Run(tc.pattern, func(t *testing.T) {
			key := StringKey(benchmarkString, MatchesRegex, tc.pattern)
			chain := Chain[string]{Status: Success, Keys: []Key[string]{key}}
			c := Compiler{MaxRegexCost: tc.cost}
			if _, err := c.Compile(chain); err != nil {
				t.Fatalf("cost %d: %v", tc.cost, err)
			}
			if tc.cost > 1 {
				c.MaxRegexCost--
				if p, err := c.Compile(chain); p != nil || !errors.Is(err, ErrRegexTooComplex) {
					t.Fatalf("limit %d: Compile = %v, %v, want nil, ErrRegexTooComplex", c.MaxRegexCost, p, err)
				}
			}
		})
	}
}

func TestRegexCostSharedBudget(t *testing.T) {
	folded := StringKey(benchmarkString, MatchesRegex, "go", IgnoreCase)
	inline := BytesKey(func(v string) ([]byte, bool) { return []byte(v), true }, DoesNotMatchRegex, []byte("(?i)go"))
	exact := StringKey(benchmarkString, MatchesRegex, "go")
	first := Chain[string]{Status: Success, Keys: []Key[string]{folded, inline}}
	second := Chain[string]{Status: Fail, Keys: []Key[string]{inline, AtLeast(0, exact, folded)}}
	c := Compiler{MaxRegexCost: 2}
	if _, err := c.Compile(first); err != nil {
		t.Fatal(err)
	}
	p, err := c.Compile(first, second)
	location, ok := errors.AsType[*CompileError](err)
	if p != nil || !errors.Is(err, ErrRegexTooComplex) || !ok || location.Chain != 1 || location.Key != 1 {
		t.Fatalf("Compile = %v, %v, want ErrRegexTooComplex at chain 1 key 1", p, err)
	}
	c.MaxRegexCost = 4
	if _, err := c.Compile(first, second); err != nil {
		t.Fatal(err)
	}
}

// TestRegexError checks that diagnostics identify the key and omit caller-supplied pattern text.
func TestRegexError(t *testing.T) {
	const pattern = "[private\r\nvalue"
	chain := Chain[[]byte]{Status: Success, Keys: []Key[[]byte]{
		StringKey(benchmarkBytes, Exists, ""),
		StringKey(benchmarkBytes, MatchesRegex, pattern),
	}}
	program, err := Compile(Chain[[]byte]{Status: Fail}, chain)
	location, ok := errors.AsType[*CompileError](err)
	if program != nil || !ok || !errors.Is(err, ErrInvalidPattern) || location.Chain != 1 || location.Key != 1 {
		t.Fatalf("Compile = %v, %v", program, err)
	}
	if msg := err.Error(); !strings.Contains(msg, string(syntax.ErrMissingBracket)) || strings.ContainsAny(msg, "\r\n") || strings.Contains(msg, "private") {
		t.Fatalf("unexpected diagnostic %q", msg)
	}
}

func TestRegexCostOverflow(t *testing.T) {
	unit := &syntax.Regexp{Op: syntax.OpAnyChar}
	full := &syntax.Regexp{Op: syntax.OpRepeat, Min: math.MaxInt, Max: math.MaxInt, Sub: []*syntax.Regexp{unit}}
	if got := regexCost(full, math.MaxInt); got != math.MaxInt {
		t.Fatalf("cost = %d, want MaxInt", got)
	}
	for _, tree := range []*syntax.Regexp{
		{Op: syntax.OpRepeat, Min: 2, Max: 2, Sub: []*syntax.Regexp{full}},
		{Op: syntax.OpRepeat, Max: math.MaxInt, Sub: []*syntax.Regexp{unit}},
		{Op: syntax.OpRepeat, Min: math.MaxInt, Max: -1, Sub: []*syntax.Regexp{unit}},
		{Op: syntax.OpConcat, Sub: []*syntax.Regexp{full, unit}},
	} {
		if got := regexCost(tree, math.MaxInt); got >= 0 {
			t.Fatalf("overflowing %s cost = %d, want rejection", tree.Op, got)
		}
	}
}

func TestRegexIgnoreCaseParsesPattern(t *testing.T) {
	selector := func(value string) (string, bool) { return value, true }
	for _, test := range []struct {
		pattern string
		value   string
		want    bool
	}{
		{`\Qa.b`, "A.B", true},
		{`\Qa.b`, "AxB", false},
		{`a|b`, "B", true},
		{`(?-i:a)b`, "aB", true},
		{`(?-i:a)b`, "AB", false},
	} {
		assertKeyMatch(t, StringKey(selector, MatchesRegex, test.pattern, IgnoreCase), test.value, test.want)
		assertKeyMatch(t, BytesKey(func(b []byte) ([]byte, bool) { return b, true }, MatchesRegex, []byte(test.pattern), IgnoreCase), []byte(test.value), test.want)
	}
	for _, pattern := range []string{`a)(b`, `x)|(?-i:y`, `(`, `\`} {
		key := StringKey(selector, MatchesRegex, pattern, IgnoreCase)
		if _, err := Compile(Chain[string]{Status: Success, Keys: []Key[string]{key}}); !errors.Is(err, ErrInvalidPattern) {
			t.Fatalf("pattern %q: Compile error = %v; want ErrInvalidPattern", pattern, err)
		}
	}
}

func TestRegexPlansMissingValues(t *testing.T) {
	for _, pattern := range []string{`ready|done`, `(?i)ready|done`, `ready`, `^ready$`, `[0-9]+-ready`, `(?:ready){0,1000}`} {
		for _, op := range []Operator{MatchesRegex, DoesNotMatchRegex} {
			assertKeyMatch(t, StringKey(func(bool) (string, bool) { return "ready", false }, op, pattern), false, false)
			assertKeyMatch(t, BytesKey(func(bool) ([]byte, bool) { return []byte("ready"), false }, op, []byte(pattern)), false, false)
		}
	}
}

// TestRegexLiteralPlans checks which expressions can use literal comparisons.
func TestRegexLiteralPlans(t *testing.T) {
	for _, test := range []struct {
		pattern    string
		literal    string
		ignoreCase bool
		kind       textKind
		fold       bool
	}{
		{`ready`, "ready", false, textContains, false},
		{`^ready`, "ready", false, textPrefix, false},
		{`ready$`, "ready", false, textSuffix, false},
		{`^ready$`, "ready", false, textEqual, false},
		{`.*ready.*`, "ready", false, textContains, false},
		{`^ready(?: now)?`, "ready", false, textPrefix, false},
		{`(go)*ready$`, "READY", true, textSuffix, true},
		{`^.*ready`, "", false, textRegex, false},
		{`ready.*$`, "", false, textRegex, false},
		{`a.*b`, "", false, textRegex, false},
		{`\Aready\z`, "ready", false, textEqual, false},
		{`^(ready)$`, "ready", false, textEqual, false},
		{`a{3}`, "aaa", false, textContains, false},
		{``, "", false, textContains, false},
		{`^$`, "", false, textEqual, false},
		{`(?i)ready`, "READY", false, textContains, true},
		{`ready`, "READY", true, textContains, true},
		{`\x{fffd}`, "�", true, textContains, true},
		{`\x{fffd}`, "", false, textRegex, false},
		{`(?m)^ready$`, "", false, textRegex, false},
		{`a(?i)b`, "", false, textRegex, false},
		{`ready|done`, "ready|done", false, textContainsAny, false},
		{`(ready|done)`, "ready|done", false, textContainsAny, false},
		{`(?i)ready|done`, "READY|DONE", false, textContainsAny, true},
		{`ready|x{2}`, "ready|xx", false, textContainsAny, false},
		{`ready|`, "", false, textContains, false},
		{`ready|(?i)done`, "", false, textRegex, false},
		{`^ready|done`, "", false, textRegex, false},
		{`^^ready`, "", false, textRegex, false},
	} {
		t.Run(test.pattern, func(t *testing.T) {
			var c compiler
			got, err := c.regexTest(test.pattern, test.ignoreCase)
			if err != nil {
				t.Fatal(err)
			}
			literal := got.literal.needle
			if got.kind == textContainsAny {
				var alternatives []string
				for _, alt := range got.alternatives {
					alternatives = append(alternatives, alt.needle)
				}
				for _, alt := range got.foldedAlternatives {
					alternatives = append(alternatives, string(alt.pattern))
				}
				literal = strings.Join(alternatives, "|")
			}
			if got.kind != test.kind || got.kind != textRegex && (got.fold != test.fold || literal != test.literal) {
				t.Fatalf("regexTest = kind %d, fold %v, literal %q; want kind %d, fold %v, literal %q",
					got.kind, got.fold, literal, test.kind, test.fold, test.literal)
			}
		})
	}
}

func TestRegexRequiredLiterals(t *testing.T) {
	for _, test := range []struct {
		pattern string
		exact   string
		folded  string
	}{
		{`[0-9]+-ready`, "-ready", ""},
		{`[0-9]+(?:alpha|beta)[a-z]*done`, "done", ""},
		{`(?i)[0-9]+ready`, "", "READY"},
		{`x*(?:token)+[0-9]`, "token", ""},
		{`[0-9]+(?:ab)?c`, "c", ""},
		{`[0-9](?i:ab)cd[0-9]`, "cd", ""},
		{`[0-9](?i:abc)d[0-9]`, "", "ABC"},
		{`^[0-9]+ready`, "", ""},
		{`ready[0-9]+`, "", ""},
		{`"id":[0-9]+,"ready":true`, `,"ready":true`, ""},
		{`ready-[0-9]+-done`, "", ""},
		{`[0-9]+(?:alpha|beta)`, "", ""},
		{`[0-9]\x{fffd}`, "", ""},
		{`[0-9](?:ab){2,3}`, "abab", ""},
		{`[0-9](?:ab){0,3}x`, "x", ""},
		{`[0-9](?i:k){2,}`, "", "KK"},
		{`[0-9](?:ab[cd]){3}`, "ab", ""},
		{`[0-9](?i:ππ)abc`, "", "ΠΠ"},
	} {
		t.Run(test.pattern, func(t *testing.T) {
			var c compiler
			got, err := c.regexTest(test.pattern, false)
			if err != nil {
				t.Fatal(err)
			}
			if got.kind != textRegex {
				t.Fatalf("kind = %d; want regex", got.kind)
			}
			var exact, folded string
			if got.regex.exact != nil {
				exact = got.regex.exact.needle
			}
			if got.regex.folded != nil {
				folded = string(got.regex.folded.pattern)
			}
			if exact != test.exact || folded != test.folded {
				t.Fatalf("required literals = %q, %q; want %q, %q", exact, folded, test.exact, test.folded)
			}
		})
	}
}

// TestRegexRepetitions compares repeated and optional expressions with [regexp.Regexp.MatchString].
func TestRegexRepetitions(t *testing.T) {
	for _, tc := range []struct {
		pattern string
		input   string
		kind    textKind
	}{
		{`^(?:green){1000}$`, strings.Repeat("green", 1000), textEqual},
		{`^((ab){2}){2}$`, "abababab", textEqual},
		{`a{2}[0-9]{0}b{3}`, "xaabbbx", textContains},
		{`(?i)^k{2}s{2}$`, "KkſS", textEqual},
		{`(?i)^\x{fffd}{2}$`, "\xff�", textEqual},
		{`^\x{fffd}{2}$`, "\xff�", textRegex},
		{`^(?:green){0,1000}$`, "blue", textRegex},
		{`(?:green){0,1000}`, "blue", textContains},
		{`.*ready.*`, "\xff\nready\n", textContains},
		{`(?i)(?:ab){0,3}key(x)?`, "\nKey", textContains},
		{`^ready.*`, "ready\nnext", textPrefix},
		{`.*ready$`, "before\nready", textSuffix},
		{`^.*ready.*$`, "before\nready", textRegex},
		{`[0-9]+|(?:a*b?)+`, "\xff", textContains},
		{`(\b){2}`, " ", textRegex},
		{`(?:ab[cd]){2}`, "abcabd", textRegex},
	} {
		t.Run(tc.pattern, func(t *testing.T) {
			var c compiler
			test, err := c.regexTest(tc.pattern, false)
			if err != nil {
				t.Fatal(err)
			}
			if test.kind != tc.kind {
				t.Fatalf("regexTest = kind %d, %v, want kind %d", test.kind, err, tc.kind)
			}
			expression := regexp.MustCompile(tc.pattern)
			key := StringKey(benchmarkString, MatchesRegex, tc.pattern)
			negated := BytesKey(benchmarkBytes, DoesNotMatchRegex, []byte(tc.pattern))
			for _, input := range []string{"", tc.input, tc.input + "x"} {
				want := expression.MatchString(input)
				assertKeyMatch(t, key, input, want)
				assertKeyMatch(t, negated, []byte(input), !want)
			}
		})
	}
}

func TestRegexDifferential(t *testing.T) {
	random := rand.New(rand.NewPCG(7, 8))
	atoms := []string{
		"a", "b", "K", "k", "s", "K", "ſ", "Σ", "é", ".", "[a-c]", "[^a]", `\d`, `\x{fffd}`,
		"(?i:ab)", "(?-i:k)", "(ab)", "(?:a|b)", `\Qa.\E`, "ab", "tok",
	}
	suffixes := []string{"", "", "", "*", "+", "?", "{2}", "{0,2}"}
	inputs := []string{"", "a", "ab", "AB", "k", "KK", "ſS", "\xff", "�", "a\xffb", "Éé", "xxtokab", "abab", "Tok"}
	selector := func(value string) (string, bool) { return value, true }
	for range 5000 {
		var pattern strings.Builder
		if random.IntN(4) == 0 {
			pattern.WriteString("^")
		}
		for i := range 1 + random.IntN(4) {
			if i > 0 && random.IntN(4) == 0 {
				pattern.WriteString("|")
			}
			pattern.WriteString(atoms[random.IntN(len(atoms))])
			pattern.WriteString(suffixes[random.IntN(len(suffixes))])
		}
		if random.IntN(4) == 0 {
			pattern.WriteString("$")
		}
		ignoreCase := random.IntN(2) == 0
		source := pattern.String()
		if ignoreCase {
			source = "(?i)" + source
		}
		expression := regexp.MustCompile(source)
		var options []TextOption
		if ignoreCase {
			options = append(options, IgnoreCase)
		}
		key := StringKey(selector, MatchesRegex, pattern.String(), options...)
		negated := BytesKey(func(value string) ([]byte, bool) { return []byte(value), true }, DoesNotMatchRegex, []byte(pattern.String()), options...)
		for range 4 {
			input := inputs[random.IntN(len(inputs))] + randomText(random, []rune("abkKKét"), random.IntN(6)) + inputs[random.IntN(len(inputs))]
			want := expression.MatchString(input)
			assertKeyMatch(t, key, input, want)
			assertKeyMatch(t, negated, input, !want)
		}
	}
}

// FuzzRegexKeys checks pattern validation and matching against [regexp].
func FuzzRegexKeys(f *testing.F) {
	f.Add(`[0-9]+-ready`, "id 12-ready", false)
	f.Add(`(?i)k\x{fffd}`, "K\xff", false)
	f.Add(`^ready$`, "ready", true)
	f.Add(`.*ready.*`, "\xff\nready\n", true)
	f.Add(`\Qa.b`, "A.B", true)
	f.Add(`^([[:digit:]]{0}K){2}$`, "kK", true)
	f.Add(`\x{fffd}{1,3}x`, "\xffx", false)
	f.Add("a\xff", "a\xff", true)
	f.Add(`(?:ab){1001}`, "ab", false)
	f.Fuzz(func(t *testing.T, pattern, input string, ignoreCase bool) {
		if len(pattern) > 64 || len(input) > 256 {
			return
		}
		source := pattern
		var options []TextOption
		if ignoreCase {
			source, options = "(?i)"+pattern, []TextOption{IgnoreCase}
		}
		expression, parseErr := regexp.Compile(source)
		key := StringKey(func(value string) (string, bool) { return value, true }, MatchesRegex, pattern, options...)
		negated := BytesKey(benchmarkBytes, DoesNotMatchRegex, []byte(pattern), options...)
		if parseErr != nil {
			_, err := Compile(Chain[string]{Status: Success, Keys: []Key[string]{key}})
			_, byteErr := Compile(Chain[[]byte]{Status: Success, Keys: []Key[[]byte]{negated}})
			if !errors.Is(err, ErrInvalidPattern) || !errors.Is(byteErr, ErrInvalidPattern) {
				t.Fatalf("pattern %q: string error = %v, byte error = %v, want ErrInvalidPattern", source, err, byteErr)
			}
			return
		}
		want := expression.MatchString(input)
		assertKeyMatch(t, key, input, want)
		assertKeyMatch(t, StringKey(benchmarkBytes, MatchesRegex, pattern, options...), []byte(input), want)
		assertKeyMatch(t, negated, []byte(input), !want)
	})
}

// BenchmarkCompileRegex measures program construction for simple and large patterns.
func BenchmarkCompileRegex(b *testing.B) {
	for _, tc := range []struct {
		name, pattern string
	}{
		{"literal", "green"},
		{"wildcards", `.*green.*`},
		{"alternation", "red|green|blue"},
		{"required", `[0-9]+-item`},
		{"fixed", `^(?:green){1000}$`},
		{"optional", `(?:green){0,1000}`},
		{"many_parts", strings.Repeat("x", 4096) + strings.Repeat("[ab]", 4096)},
	} {
		b.Run(tc.name, func(b *testing.B) {
			key := StringKey(benchmarkString, MatchesRegex, tc.pattern)
			chain := Chain[string]{Status: Success, Keys: []Key[string]{key}}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := Compile(chain); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkCompileRegexBudget measures the cost of checking and rejecting a counted repetition.
func BenchmarkCompileRegexBudget(b *testing.B) {
	key := StringKey(benchmarkString, MatchesRegex, `^(?:green[0-9]){1000}$`)
	chain := Chain[string]{Status: Success, Keys: []Key[string]{key}}
	for _, tc := range []struct {
		want error
		name string
		cost int
	}{
		{name: "disabled", cost: 0, want: nil},
		{name: "allowed", cost: 7002, want: nil},
		{name: "rejected", cost: 7001, want: ErrRegexTooComplex},
	} {
		b.Run(tc.name, func(b *testing.B) {
			c := Compiler{MaxRegexCost: tc.cost}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := c.Compile(chain); !errors.Is(err, tc.want) {
					b.Fatalf("Compile error = %v, want %v", err, tc.want)
				}
			}
		})
	}
}

// BenchmarkRegexWildcards measures a successful search with optional surrounding text.
func BenchmarkRegexWildcards(b *testing.B) {
	body := benchmarkHTML(4096) + "ready"
	program := benchmarkCompile(b, Or, []Key[string]{StringKey(benchmarkString, MatchesRegex, `.*ready.*`)})
	b.SetBytes(int64(len(body)))
	benchmarkEvaluate(b, program, body, true)
}

// BenchmarkRegexPlans measures literal regex plans and required-literal filters on a non-matching body.
func BenchmarkRegexPlans(b *testing.B) {
	body := benchmarkHTML(4096)
	for _, test := range []struct {
		name, pattern string
		options       []TextOption
	}{
		{"literal", `Invalid password`, nil},
		{"literal_fold", `invalid password`, []TextOption{IgnoreCase}},
		{"inline_fold", `(?i)invalid password`, nil},
		{"required_literal", `[0-9]+ attempts? remaining`, nil},
		{"required_fold", `(?i)[0-9]+ attempts? remaining`, nil},
		{"required_after_prefix", `class="item-[0-9]+"><a href="/logout"`, nil},
		{"alternation", `Invalid password|Account locked|Too many attempts`, nil},
		{"alternation_fold", `(?i)invalid password|account locked|too many attempts`, nil},
		{"anchored", `^HTTP/1\.[01] 5[0-9]{2}`, nil},
	} {
		program := benchmarkCompile(b, Or, []Key[string]{StringKey(benchmarkString, MatchesRegex, test.pattern, test.options...)})
		expression := regexp.MustCompile(test.pattern)
		if len(test.options) > 0 {
			expression = regexp.MustCompile("(?i)" + test.pattern)
		}
		b.Run(fmt.Sprintf("%s/StringKey", test.name), func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			benchmarkEvaluate(b, program, body, false)
		})
		b.Run(fmt.Sprintf("%s/Regexp", test.name), func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(body)))
			for b.Loop() {
				if expression.MatchString(body) {
					b.Fatal("unexpected match")
				}
			}
		})
	}
}
