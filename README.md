# keycheck-go

[![Go Reference](https://pkg.go.dev/badge/github.com/colduction/keycheck-go.svg)](https://pkg.go.dev/github.com/colduction/keycheck-go)
[![Go version](https://img.shields.io/github/go-mod/go-version/colduction/keycheck-go)](./go.mod)
[![License](https://img.shields.io/github/license/colduction/keycheck-go)](./LICENSE)

Compile ordered keychains once, then evaluate caller-owned values without I/O.
The model follows OpenBullet2's KeyCheck; comparisons and regex follow Go semantics.

- **Typed** – generic selectors over your own types. Ordinary comparisons and concrete scalar route lookups use no reflection during evaluation.
- **Low overhead** – built-in literal and scalar checks evaluate without allocations when selectors do.
- **Fast text search** – rare-byte literal search, word-at-a-time case folding, and literal-aware regex plans.
- **Safe to share** – compiled programs are immutable and can be evaluated from many goroutines.
- **Configurable** – bound compilation, select a subset of chains by value, and tune set membership and output buffer sizes.
- **HTTP-ready** – the optional `httpcheck` package evaluates borrowed status, headers, trailers, and body.

## Install

Use Go 1.27.5 to build and test this module.

```sh
go get github.com/colduction/keycheck-go@latest
```

## Quick start

```go
statusCode := func(code int64) (int64, bool) { return code, true }

program, err := keycheck.Compile(keycheck.Chain[int64]{
	Status: keycheck.Success,
	Mode:   keycheck.And,
	Keys: []keycheck.Key[int64]{
		keycheck.IntKey(statusCode, keycheck.GreaterThanOrEqualTo, 200),
		keycheck.IntKey(statusCode, keycheck.LessThan, 300),
	},
})
if err != nil {
	return err
}

result, err := program.Evaluate(204, keycheck.None)
// result.Status == keycheck.Success, result.Matched == true, result.Chain == 0
```

A **selector** is a `func(T) (V, bool)` that returns a value and reports whether it is present.
`T` can be any struct, pointer, scalar, slice, or map you already have.

`keycheck.MustCompile(chains...)` returns a program directly and panics with the compilation error on invalid configuration.
It uses the same validation, snapshots, and default limits as `Compile`.

## Evaluation

| Rule        | Behavior                                                                                           |
| ----------- | -------------------------------------------------------------------------------------------------- |
| Order       | Chains run in declaration order, and the first matching chain wins.                                |
| Modes       | `Or` (the zero value) needs any key, `And` needs every key; keys run left to right and stop early. |
| Empty chain | Never matches, even with `And`.                                                                    |
| Result      | `Result.Chain` is the matching chain's original index, or `-1` for no match or an error.           |
| Fallback    | Always explicit: pass `keycheck.Ban` for OpenBullet2's default, or the current status to keep it.  |
| Statuses    | `Status` is a string type, so you can define your own. Duplicate statuses are allowed.             |
| Programs    | A zero-value `Program` returns the fallback; a nil `*Program` returns `ErrNilProgram`.             |

| Method                              | Returns                                                                        |
| ----------------------------------- | ------------------------------------------------------------------------------ |
| `Evaluate(input, fallback)`         | The first matching chain, or the fallback.                                     |
| `AppendMatches(dst, input)`         | Every matching chain, appended to `dst` in order. No match leaves `dst` as is. |
| `AppendTrace(dst, input, fallback)` | The `Evaluate` decision, plus one `TraceEntry` per top-level key it reached.   |

`AppendMatches` and `AppendTrace` reuse the destination when it has enough capacity. Error reporting and regular expression execution can still allocate.
Trace entries record chain index, key index, result, and error; they hold no selected values, though a `CustomKey` error may carry its own data.

### Sizing reusable buffers

`MaxMatches()` counts nonempty chains. `MaxTraceEntries()` counts top-level keys, with one entry per group. Both are constant-time upper bounds on **additional** output and return zero on nil or empty programs.

```go
matches := make([]keycheck.Result, 0, program.MaxMatches())
trace := make([]keycheck.TraceEntry, 0, program.MaxTraceEntries())

matches, err = program.AppendMatches(matches[:0], 204)
if err != nil {
	return err
}
result, trace, err = program.AppendTrace(trace[:0], 204, keycheck.None)
```

Each method evaluates independently. Use one buffer per worker and keep the returned slice. If you have an existing prefix, reserve space for its length plus the bound. To spend less up front, choose a smaller capacity such as `min(64, program.MaxMatches())`. The slice can grow when needed.

### Compilation limits

`keycheck.Compile` uses the defaults. Use named fields to customize a `Compiler` for any input type. For example, a service with independently supplied rule sets could start with these limits.

```go
compiler := keycheck.Compiler{
	MaxDepth:             16,
	MaxKeys:              4096,
	MaxChains:            1024,
	MaxPatternBytes:      4096,
	MaxTotalPatternBytes: 128 << 10,
	MaxRegexCost:         8192,
	MaxSetValues:         16384,
}
program, err := compiler.Compile(chains...)
```

| Field                  |   Default | Limits                                                                          |
| ---------------------- | --------: | ------------------------------------------------------------------------------- |
| `MaxDepth`             |        64 | Nested key levels, counting the outer key and the deepest leaf.                 |
| `MaxKeys`              |    65,536 | Key occurrences across all chains; a shared group counts every time it appears. |
| `MaxChains`            | Unlimited | Declared chains, including empty chains.                                        |
| `MaxPatternBytes`      | Unlimited | Bytes in one literal or regex source passed to a text key.                      |
| `MaxTotalPatternBytes` | Unlimited | Source bytes across all text keys, including repeated operands.                 |
| `MaxRegexCost`         | Unlimited | Estimated expansion cost across distinct compiled regex sources.                |
| `MaxSetValues`         | Unlimited | Supplied set members across all occurrences, including duplicates.              |

Zero selects the default and negative values return `ErrInvalidLimit` directly.
If you use positional literals such as `Compiler{16, 4096}`, switch to `Compiler{MaxDepth: 16, MaxKeys: 4096}` to accommodate the additional fields.
Each chain or group reserves its immediate children before compiling them. If a group cannot fit, the compiler reports `ErrTooManyKeys` at that group.
Each compilation starts with a fresh budget shared across all chains and routes. An unchanged `Compiler` is safe for concurrent use.

Byte limits apply before parsing or building folded search tables. Existence checks ignore the operand. The implicit `(?i)` for `IgnoreCase` adds no source bytes. The regex estimate runs after parsing and before expansion. It counts literal runes, character class endpoints, operators, and copies required by repetition. For example, `(?:ab){2,4}` costs 10 units for four copies of two runes and two optional branches. Reusing the same compiled expression costs no extra units.

These are workload limits. Actual heap use also depends on the parser, operand types, and callbacks. Bound rule input before constructing keys if you need to limit the cost of copying byte operands and set members. Set limits count members, so also bound the size of each member in the application.

## Keys

| Constructor         | Selects                                         | Operators                                                                                       |
| ------------------- | ----------------------------------------------- | ----------------------------------------------------------------------------------------------- |
| `StringKey`         | Any type with underlying `string` or `[]byte`   | `EqualTo`, `Contains`, `StartsWith`, `EndsWith`, `MatchesRegex`, `Exists`, and their negations  |
| `BytesKey`          | Any type with underlying `[]byte`               | Same as `StringKey`, without copying the input                                                  |
| `IntKey`            | Any signed or unsigned integer type             | `EqualTo`, `NotEqualTo`, `LessThan`, `LessThanOrEqualTo`, `GreaterThan`, `GreaterThanOrEqualTo` |
| `FloatKey`          | Any type with underlying `float32` or `float64` | Same as `IntKey`                                                                                |
| `BoolKey`           | Any type with underlying `bool`                 | `Is`, `IsNot`                                                                                   |
| `InKey`, `NotInKey` | One comparable value                            | Membership or exclusion in a fixed set                                                          |
| `ListKey`           | Any slice of comparable elements                | `Contains`, `DoesNotContain`, `Exists`, `DoesNotExist`                                          |
| `DictionaryKey`     | Any map with one comparable key/value type      | `HasKey`, `HasValue`, `Exists`, and their negations                                             |
| `CompareKey`        | Two selectors of one `cmp.Ordered` type         | Same as `IntKey`, with both operands chosen at run time                                         |
| `CustomKey`         | Your `T`                                        | Your `func(T) (bool, error)`                                                                    |

Negations are `NotEqualTo` and the `DoesNot…` operators, such as `DoesNotContain` and `DoesNotMatchRegex`.

Type arguments are inferred from the selector and expected value. Defined types work directly, without conversion selectors:

```go
type ID uint64
type Score float32

idKey := keycheck.IntKey(func(id ID) (ID, bool) { return id, true }, keycheck.GreaterThan, 42)
scoreKey := keycheck.FloatKey(func(score Score) (Score, bool) { return score, true }, keycheck.GreaterThanOrEqualTo, 0.5)
listKey := keycheck.ListKey(func(ids []ID) ([]ID, bool) { return ids, true }, keycheck.Contains, 42)
```

`IntKey` includes `uintptr`; numeric comparisons preserve the selected type's precision and signedness.
`DictionaryKey` uses the same type for map keys, map values, and the expected operand, such as `map[ID]ID`.
Lists and dictionaries use native Go equality, including its NaN behavior and interface comparison or hashing panics for non-comparable dynamic values.
If a selector is an untyped `nil`, specify its value type, as in `StringKey[Input, string](nil, EqualTo, "")` or `BytesKey[Input, []byte](nil, EqualTo, nil)`.
When storing `StringKey` as a function value without a destination type, specify the input, selected value, and pattern types, as in `makeKey := keycheck.StringKey[httpcheck.Input, []byte, string]`.

<details>
<summary><strong>Matching rules</strong></summary>

- A missing value matches only `DoesNotExist`; a negated operator does not turn absence into a match.
- A present empty value exists, including a nil slice or map that the selector reports as present.
- Existence operators ignore the right operand.
- List and dictionary comparisons are case-sensitive and compare whole elements. Dictionary existence refers to the map itself, not an entry.
- Regex uses Go `regexp` syntax and matches anywhere unless anchored. .NET-only constructs, such as backreferences and lookaround, fail at compile time.
- Float comparisons use Go operators, including NaN, infinity, and signed-zero behavior.
- `CompareKey` calls `left` once, then `right` only if `left` is present. A missing operand never matches.

</details>

### Set membership

Use `InKey(region, "east", "west")` or `NotInKey(region, excluded...)` for a single selector and multiple candidate values. The selector runs once. Missing values match neither check. With an empty set, `InKey` always returns false and `NotInKey` matches every present value. The constructor takes a shallow snapshot of the arguments.

By default, small sets use a scan and large sets use a shared read-only map. Use `SetOptions` when you know the distribution or need different equality.

```go
regions := keycheck.SetOptions[string]{
	Normalize:      strings.ToLower,
	IndexThreshold: 16,
	IndexCapacity:  256,
}
allowed := regions.InKey(region, allowedRegions...)
blocked := regions.NotInKey(region, blockedRegions...)
```

| Option           | Behavior                                                                                                                                                                    |
| ---------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `IndexThreshold` | Zero chooses automatically. Negative forces a scan. One indexes every eligible nonempty set. Larger values set the minimum argument count.                                  |
| `IndexCapacity`  | Expected distinct values. Zero reserves up to 256, negative disables the hint, and a positive hint is capped at the supplied count.                                         |
| `Normalize`      | Transforms each candidate once when the key is first compiled within budget and each present selection once per evaluation. Use a deterministic, concurrency-safe function. |
| `Equal`          | Compares the selected value with each candidate in order, after normalization. Custom equality always scans and stops on a match.                                           |

Default equality follows Go, including NaN. Interface-bearing values that can encounter non-comparable dynamic types use scans and retain Go comparison behavior. Use `Equal: strings.EqualFold` for Unicode simple folding. Lowercasing has different Unicode semantics and may allocate. Normalizers and comparators follow the same ownership and concurrency rules as selectors.

### Case-insensitive text

Pass `keycheck.IgnoreCase` to `StringKey` or `BytesKey`:

```go
keycheck.StringKey(title, keycheck.Contains, "welcome back", keycheck.IgnoreCase)
```

- It uses Unicode simple case folding: `k` matches `K` and the Kelvin sign, but `ss` does not match `ß`, and nothing is normalized.
- Invalid UTF-8 bytes compare as the replacement character, U+FFFD.
- Regex patterns are parsed as if they began with `(?i)`, and inline flags such as `(?-i:…)` still apply.

### Errors

- `Compile` rejects empty statuses, invalid modes, zero-value keys, nil selectors or callbacks, unsupported operators, invalid options, invalid regex, out-of-range `AtLeast` or `Exactly` counts, and programs beyond `MaxDepth` or `MaxKeys`.
  For a chain or key error, `*CompileError` reports chain and key indices and works with `errors.Is` and `errors.As`.
  Invalid regex diagnostics include the syntax error category and omit the supplied pattern.
- Resource failures are classified by `ErrTooManyChains`, `ErrTooManyKeys`, `ErrNestingTooDeep`, `ErrPatternTooLarge`, `ErrTooManyPatternBytes`, `ErrRegexTooComplex`, and `ErrTooManySetValues`.
- Built-in keys return no evaluation errors. Go comparison and map lookup panics still apply to interface values. A `CustomKey` error stops evaluation and arrives wrapped in `*EvalError`: `Evaluate` returns the fallback, and `AppendMatches` returns the matches found so far.
  Callback panics propagate.

## Groups

Groups are keys, so they nest inside chains and other groups.

| Group                 | Matches when                                                         |
| --------------------- | -------------------------------------------------------------------- |
| `All(keys...)`        | Every child matches. An empty group matches.                         |
| `Any(keys...)`        | Any child matches. An empty group does not.                          |
| `Not(key)`            | The child does not match, including because of a missing value.      |
| `AtLeast(n, keys...)` | At least `n` children match.                                         |
| `Exactly(n, keys...)` | Exactly `n` children match, so `Exactly(0, …)` matches when none do. |

```go
type Sample struct {
	Name        string
	Used, Limit uint64
}

name := func(s Sample) (string, bool) { return s.Name, true }
used := func(s Sample) (uint64, bool) { return s.Used, true }
limit := func(s Sample) (uint64, bool) { return s.Limit, true }

ready := keycheck.All(
	keycheck.Any(
		keycheck.StringKey(name, keycheck.StartsWith, "service-", keycheck.IgnoreCase),
		keycheck.StringKey(name, keycheck.EqualTo, "worker", keycheck.IgnoreCase),
	),
	keycheck.CompareKey(used, keycheck.LessThan, limit),
)
```

Group constructors copy their children.
Children run left to right and stop once the result is known, but compilation validates every child, including ones evaluation would skip.
`n` must be between zero and the number of children.
Errors pass through groups, including `Not`: `EvalError.Key` stays the top-level index, and the message names each nested child, as in `group key 1: group key 0: …`.

## Indexed routing

Use `CompileIndexed` when a selector identifies the only relevant chains. For an ordinary ordered scan, keep using `Compile`. An index adds a map lookup and memory overhead, so small rule sets and frequent first-chain hits may favor a scan.

```go
type Event struct {
	Service string
	Region  string
}

service := func(e Event) (string, bool) { return e.Service, e.Service != "" }
region := func(e Event) (string, bool) { return e.Region, e.Region != "" }

options := keycheck.IndexOptions[string]{
	Compiler:         keycheck.Compiler{MaxKeys: 4096, MaxSetValues: 1024},
	MaxRoutes:        128,
	IndexCapacity:    32,
	Normalize:        strings.ToLower,
	RejectDuplicates: true,
	Missing:          new("review"),
	Unknown:          new("review"),
}
index, err := options.Compile(service,
	keycheck.On("worker", keycheck.Chain[Event]{
		Status: keycheck.Success,
		Keys:   []keycheck.Key[Event]{keycheck.InKey(region, "east", "west")},
	}),
	keycheck.On("review", keycheck.Chain[Event]{
		Status: "REVIEW",
		Keys:   []keycheck.Key[Event]{keycheck.All[Event]()},
	}),
)
if err != nil {
	return err
}

event := Event{Service: "Worker", Region: "east"}
result, err := index.Evaluate(event, keycheck.None)
```

- For defaults, use `keycheck.CompileIndexed(service, routes...)`. To set only compiler limits, use `compiler.CompileIndexed(service, routes...)`.
- Each `On(value, chains...)` borrows its chains until compilation. The compiler snapshots the chains and validates every route. The selector runs once per indexed operation with a nonempty index. Other routes run no predicates and produce no trace entries.
- Chain indices follow the original flattened declaration order, including empty chains. Repeated normalized values merge in order unless `RejectDuplicates` is set. `MaxRoutes` bounds declarations including duplicates and empty routes. `IndexCapacity` hints at distinct values and follows the same sign conventions as the set hint.
- `Missing` handles absent selections and `Unknown` handles present unmapped values. Nil chooses no chains. Both target existing routes and are resolved at compilation. When a known route fails its checks, evaluation returns the method's fallback. A route with no chains is ignored. A route with only empty chains is known and never matches.
- Invalid route keys, including NaN and unhashable interface values, return `ErrInvalidRoute`. Those values in input select the unknown route. Other configuration errors include `ErrDuplicateRoute`, `ErrTooManyRoutes`, and `ErrUnknownRoute`.
- `Evaluate`, `AppendMatches`, and `AppendTrace` use the same result and error contracts as ordinary programs. `MaxMatches()` and `MaxTraceEntries()` give the largest bound across routes. Use `selected := index.Select(event)` for per-route sizes and to reuse one routing decision with the same input.

## HTTP

The `httpcheck` package evaluates response data your application has already read and a URL address supplied by your application.
In this example, `address` is the URL string your application wants to check.

```go
program, err := keycheck.Compile(keycheck.Chain[httpcheck.Input]{
	Status: keycheck.Success,
	Mode:   keycheck.And,
	Keys: []keycheck.Key[httpcheck.Input]{
		keycheck.IntKey(httpcheck.StatusCode, keycheck.EqualTo, http.StatusOK),
		keycheck.StringKey(httpcheck.Address, keycheck.Contains, "/dashboard"),
		keycheck.StringKey(httpcheck.Header("Content-Type"), keycheck.Contains, "application/json"),
		keycheck.StringKey(httpcheck.Body, keycheck.Contains, `"ready":true`),
	},
})
if err != nil {
	return err
}

result, err := program.Evaluate(httpcheck.Input{
	Address:    address,
	StatusCode: response.StatusCode,
	Header:     response.Header,
	Trailer:    response.Trailer, // Final trailers, after the body is consumed.
	Body:       body,             // Already read and size-limited by the application.
}, keycheck.None)
```

| Selector                               | Selects                      | Absent when                            |
| -------------------------------------- | ---------------------------- | -------------------------------------- |
| `Address`                              | Supplied URL address         | It is empty                            |
| `StatusCode`                           | Status code                  | It is zero                             |
| `Header(name)`                         | First header value           | The header is missing or has no values |
| `HeaderValues(name)`                   | All header values            | The header key is missing              |
| `Trailer(name)`, `TrailerValues(name)` | The same, for final trailers | The same rules                         |
| `Body`, `BodyLength`                   | Body bytes, or their length  | `Body` is nil                          |

> [!IMPORTANT]
> `httpcheck` never sends requests or touches body streams. Reading, size limits, decompression, and closing stay with your application.
> Header names are canonicalized once; header maps you fill in yourself must use canonical keys, as `http.Header.Get` requires.

`Input` borrows maps and bytes without copying. `http.Header` and forks with the same `map[string][]string` underlying type assign directly.
Address keys compare the supplied text unchanged, without parsing or normalization. Your application chooses the original request URL or the URL reached after redirects.
Use `StringKey` for a string pattern or `BytesKey` for a byte slice pattern. Both read `httpcheck.Body` directly without copying it. A nil body is absent. A non-nil empty slice is present and matches `EqualTo, ""`.
Neither constructor parses JSON, HTML, or cookies. Parse once and use typed selectors for structured checks.

## Concurrency and ownership

- Compiled programs are immutable. Share one across goroutines with read-only or separately owned inputs.
- Evaluation borrows input and never retains it. Don't modify a body, map, or slice while it is being evaluated.
- Compilation snapshots chain and key slices. `BytesKey` copies the expected bytes for comparisons when it is called.
- Selectors and custom predicates must be safe for concurrent use. Their allocations, blocking, and I/O are the caller's responsibility.
- Each selector runs once per operand that evaluation reaches.
- The package starts no goroutines and keeps no global caches or locks. Concurrent compilations of the same indexed or normalized set key share its first preparation. Normalizers must avoid recursively compiling their own key. Evaluation uses the prepared set without locking.
- To reload rules, compile a new program and publish it through an `atomic.Pointer[keycheck.Program[T]]`. A failed compilation leaves the current program in place.

## Performance

### Running with limited CPU and memory

- Compile once per rule change. Simple keys reuse their predicates across compilations. A single compilation shares identical regular expressions and folded literal plans across keys. The temporary lookup maps are released after compilation.
- Use small inputs or pointers to read-only structs. Evaluation passes the input by value to each reached predicate. Place cheap, selective checks first when the order of callbacks and errors permits it.
- Reuse destination slices per worker. Clear trace entries before reusing storage if custom errors might retain large objects. Bound the number of readers and concurrent rule reloads in the application. During a reload, allow room for both versions until readers release the previous program.
- Regex matching can need scratch space on first use or after garbage collection. Large literal alternations may scan the input once per alternative. Measure representative misses as well as early matches.

### Search and measurement

Literal searches start at a predicted rare byte using the byte ranks from Andrew Gallant's [memchr](https://github.com/BurntSushi/memchr) (Unlicense or MIT).
When candidates are frequent, the matcher checks two byte positions in parallel across adjacent words. Each candidate still requires a full comparison.
For dense matches on patterns of 64 bytes or more, exact search uses [Crochemore and Perrin's Two-Way algorithm](https://doi.org/10.1145/116825.116845). It uses constant scratch space and linear time. Shorter patterns use Go's `strings.Index` as the final fallback.
Case-insensitive searches can use up to three Unicode anchors and fall back to [Knuth–Morris–Pratt](https://doi.org/10.1137/0206024). Its failure table skips prefixes that would repeat the same failed comparison.

Equality, prefix, and suffix checks skip the search tables. Literal regular expressions, fixed literal repetitions, and unconditional empty matches can skip the regex engine.
Boolean regex checks can drop optional text at either outer edge. For example, `.*ready.*` only needs a substring search. Anchors still apply, and the compiler charges the full pattern against its limits.

The following benchmarks separate construction and compilation from repeated parallel evaluation. The mixed workload uses 4,096 chains with an integer comparison, a folded prefix, and a folded regex alternation. Readers exercise first, middle, last, and missing matches.

```sh
go test -run='^$' -bench='^Benchmark(Body|Evaluate)$' -benchmem -cpu=4 -count=10 ./httpcheck
go test -run='^$' -bench='^Benchmark(LiteralSearch|LiteralSearchAdversarial|RegexWildcards)$' -benchmem -cpu=4 -count=10 .
GOMEMLIMIT=32MiB go test -run='^$' -bench='^Benchmark(BuildProgram|EvaluateLargeProgram|CompileFolded|GroupCompile)$' -benchmem -cpu=2 -benchtime=100ms -count=8 .
GOMEMLIMIT=32MiB go test -run='^$' -bench='^Benchmark(Indexed|IndexedServices|SetKeys|CompileRegexBudget)$' -benchmem -cpu=2 -benchtime=100ms -count=8 .
```

`GOMEMLIMIT` is a soft runtime memory target. The benchmark reports allocated bytes per operation. Use heap profiles to measure live memory for your own rule set.

## OpenBullet2 compatibility

Behavior follows [OpenBullet2 KeyCheck at `6b244ac7`](https://github.com/openbullet/OpenBullet2/blob/6b244ac7a58499dc00054d7aef1e1bb400ab2cd9/RuriLib/Models/Blocks/Custom/KeycheckBlockInstance.cs) and its [conditions](https://github.com/openbullet/OpenBullet2/blob/6b244ac7a58499dc00054d7aef1e1bb400ab2cd9/RuriLib/Functions/Conditions/Conditions.cs).
This package covers key families and ordered chain evaluation, not the OpenBullet2 scripting runtime: it does not import LoliCode or configs, coerce dynamic values, or apply runner and proxy BAN/RETRY policies.

Intentional differences are Go regex syntax, IEEE float equality, explicit missing-value rules, an explicit fallback, required chain statuses, and constant right operands: use `CompareKey` for values read at run time and `CustomKey` for other dynamic checks.

## License

[MIT](LICENSE)
