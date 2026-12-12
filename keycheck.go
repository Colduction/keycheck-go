// Package keycheck compiles ordered keychains into reusable, in-memory evaluators.
//
// Compile rules once and share the resulting [Program] across goroutines.
// Evaluation borrows caller-owned input and performs no I/O.
// Selectors and custom predicates must be safe for their callers' concurrency.
package keycheck

import (
	"errors"
	"fmt"
	"math"
	"slices"
)

// Status identifies an evaluation outcome.
// Applications may define additional statuses by converting strings.
type Status string

// Conventional statuses have no control-flow effects beyond identifying a result.
const (
	Success Status = "SUCCESS"
	Fail    Status = "FAIL"
	Invalid Status = "INVALID"
	Custom  Status = "CUSTOM"
	Retry   Status = "RETRY"
	Ban     Status = "BAN"
	Error   Status = "ERROR"
	None    Status = "NONE"
)

// Mode determines how a chain combines its keys.
// The zero value is [Or].
type Mode uint8

const (
	// Or matches when any key matches.
	Or Mode = iota

	// And matches when every key matches.
	And
)

// Operator identifies a built-in comparison.
// Each key constructor documents its supported operators.
// [Compile] rejects operators unsupported by a key's value type.
type Operator uint8

// Built-in comparison operators follow Go equality and ordering rules.
// Existence is determined by the selector's presence result.
const (
	EqualTo Operator = iota
	NotEqualTo
	Contains
	DoesNotContain
	Exists
	DoesNotExist
	MatchesRegex
	DoesNotMatchRegex
	LessThan
	LessThanOrEqualTo
	GreaterThan
	GreaterThanOrEqualTo
	Is
	IsNot
	HasKey
	DoesNotHaveKey
	HasValue
	DoesNotHaveValue
	StartsWith
	DoesNotStartWith
	EndsWith
	DoesNotEndWith
)

// Configuration and receiver errors can be classified with [errors.Is].
var (
	ErrInvalidMode         = errors.New("keycheck: invalid chain mode")
	ErrInvalidStatus       = errors.New("keycheck: empty chain status")
	ErrInvalidKey          = errors.New("keycheck: invalid key or nil selector")
	ErrInvalidOperator     = errors.New("keycheck: unsupported operator")
	ErrInvalidPattern      = errors.New("keycheck: invalid regular expression")
	ErrInvalidOption       = errors.New("keycheck: invalid text option")
	ErrInvalidThreshold    = errors.New("keycheck: invalid match threshold")
	ErrNestingTooDeep      = errors.New("keycheck: key nesting limit exceeded")
	ErrTooManyKeys         = errors.New("keycheck: expanded key limit exceeded")
	ErrTooManyChains       = errors.New("keycheck: chain limit exceeded")
	ErrTooManyRoutes       = errors.New("keycheck: route limit exceeded")
	ErrInvalidRoute        = errors.New("keycheck: invalid route value")
	ErrDuplicateRoute      = errors.New("keycheck: duplicate route")
	ErrUnknownRoute        = errors.New("keycheck: undefined fallback route")
	ErrPatternTooLarge     = errors.New("keycheck: pattern byte limit exceeded")
	ErrTooManyPatternBytes = errors.New("keycheck: total pattern byte limit exceeded")
	ErrRegexTooComplex     = errors.New("keycheck: regular expression cost limit exceeded")
	ErrTooManySetValues    = errors.New("keycheck: set value limit exceeded")
	ErrInvalidLimit        = errors.New("keycheck: invalid compiler limit")
	ErrNilProgram          = errors.New("keycheck: nil program")
)

// Selector returns a value from input and reports whether it is present.
// Presence is independent of the value: empty strings, nil slices, nil maps,
// and numeric zero are present when the second result is true.
// A selector is called once for each operand reached during evaluation.
// It must not retain borrowed input beyond the caller's permitted lifetime.
type Selector[T, V any] func(T) (V, bool)

// Key describes a predicate to compile as part of a [Chain].
// Use the typed key constructors or [CustomKey] to create one.
// The zero value is invalid.
// Keys can be reused across chains and compilations.
type Key[T any] struct {
	compile func(*compiler) (predicate[T], error)
}

// Chain associates a status with an ordered group of keys.
// Empty chains never match, including chains using [And].
type Chain[T any] struct {
	// Status is the result when this chain matches and must not be empty.
	Status Status

	// Keys contains the predicates in evaluation order.
	// [Compile] snapshots this slice; later changes do not affect the program.
	Keys []Key[T]

	// Mode combines keys using [Or] or [And], with left-to-right short-circuiting.
	Mode Mode
}

// Result describes an evaluation without retaining its input.
type Result struct {
	// Status is the matching chain's status, or the supplied fallback.
	Status Status

	// Matched reports whether a chain matched.
	Matched bool

	// Chain is the matching chain's original zero-based index, or -1 on no match or error.
	Chain int
}

// CompileError identifies invalid configuration.
// It supports [errors.Is] and [errors.As] through [CompileError.Unwrap].
type CompileError struct {
	// Err describes the invalid configuration.
	Err error

	// Chain is the original zero-based chain index.
	Chain int

	// Key is the zero-based key index, or -1 for a chain-level error.
	Key int
}

// Error returns the configuration error with its location.
func (e *CompileError) Error() string {
	if e.Key < 0 {
		return fmt.Sprintf("keycheck: chain %d: %v", e.Chain, e.Err)
	}
	return fmt.Sprintf("keycheck: chain %d key %d: %v", e.Chain, e.Key, e.Err)
}

// Unwrap returns the underlying configuration error.
func (e *CompileError) Unwrap() error {
	return e.Err
}

// EvalError identifies a failing custom predicate.
// It supports [errors.Is] and [errors.As] through [EvalError.Unwrap].
type EvalError struct {
	// Err is the error returned by the custom predicate.
	Err error

	// Chain is the original zero-based chain index.
	Chain int

	// Key is the zero-based key index.
	Key int
}

// Error returns the predicate error with its location.
func (e *EvalError) Error() string {
	return fmt.Sprintf("keycheck: chain %d key %d: %v", e.Chain, e.Key, e.Err)
}

// Unwrap returns the custom predicate's error.
func (e *EvalError) Unwrap() error {
	return e.Err
}

// Program is an immutable collection of compiled chains.
// Its zero value contains no chains and always returns the fallback.
// Programs can be evaluated concurrently if their selectors, custom predicates,
// and caller-owned inputs permit concurrent access.
// Compilation allocates. Ordinary built-in evaluation with allocation-free selectors does not allocate.
// Regular expressions may allocate internal execution storage on cold use or pool misses.
type Program[T any] struct {
	chains    []compiledChain[T]
	traceSize int
}

// MaxMatches returns an upper bound on the number of results that
// [Program.AppendMatches] can append in one call. It counts nonempty chains.
// A nil receiver returns zero.
func (p *Program[T]) MaxMatches() int {
	if p == nil {
		return 0
	}
	return len(p.chains)
}

// MaxTraceEntries returns an upper bound on the number of entries that
// [Program.AppendTrace] can append in one call. Each top-level group counts once.
// A nil receiver returns zero.
func (p *Program[T]) MaxTraceEntries() int {
	if p == nil {
		return 0
	}
	return p.traceSize
}

// Compiler configures resource limits for compiling any input type.
// Its zero value uses the default limits.
// A [Compiler] can be reused across input types through its generic [Compiler.Compile] method.
// It retains no programs, caches, or input values between calls.
// Concurrent compilation is safe while its configuration remains unchanged.
// Limits apply across all chains, including nested groups and indexed routes.
// They bound work by input size and complexity. Constructor snapshots,
// parser scratch space, and application data are outside the compiler's control.
type Compiler struct {
	// MaxDepth limits nested key levels, counting the outer key and deepest leaf.
	// Negative values are invalid.
	//
	// Default: 64 when zero.
	MaxDepth int

	// MaxKeys limits expanded key occurrences across all chains.
	// Each chain and group reserves its direct children before compiling them.
	// Reused groups count at each occurrence. Negative values are invalid.
	// Operand sizes and callback memory are outside this limit.
	//
	// Default: 65,536 when zero.
	MaxKeys int

	// MaxChains limits the number of declared chains, including empty chains.
	// Zero allows any count representable by an int.
	MaxChains int

	// MaxPatternBytes limits each text literal or regex source in bytes.
	// Existence checks ignore the operand. Zero allows any size.
	MaxPatternBytes int

	// MaxTotalPatternBytes limits the sum of source bytes across text comparisons.
	// Repeated keys count at every occurrence. Zero allows any total.
	MaxTotalPatternBytes int

	// MaxRegexCost limits the total estimated cost of distinct regular expressions.
	// Cost accounts for literal runes, character class endpoints, operators,
	// captures, and expanded repetitions after parsing. Zero disables estimation.
	MaxRegexCost int

	// MaxSetValues limits the total number of arguments to [InKey] and [NotInKey],
	// counting duplicates and reused keys at every occurrence. Zero allows any total.
	MaxSetValues int
}

type predicate[T any] func(T) (bool, error)

type compiledChain[T any] struct {
	status Status
	first  predicate[T]
	rest   []predicate[T]
	index  int
	mode   Mode
}

type compiler struct {
	regexes         map[string]*textTest
	foldedRegexes   map[string]*textTest
	folded          map[string]*foldedLiteral
	depth           int
	maxDepth        int
	remaining       int
	chains          int
	maxChains       int
	maxPatternBytes int
	patternBudget   int
	regexBudget     int
	setBudget       int
}

const defaultMaxKeys = 65536

func consume(remaining *int, n int) bool {
	if *remaining == 0 || n == 0 {
		return true
	}
	if n > *remaining {
		return false
	}
	*remaining -= n
	if *remaining == 0 {
		*remaining = -1
	}
	return true
}

func (c *compiler) reservePattern(n int) error {
	if c.maxPatternBytes > 0 && n > c.maxPatternBytes {
		return ErrPatternTooLarge
	}
	if !consume(&c.patternBudget, n) {
		return ErrTooManyPatternBytes
	}
	return nil
}

func (c *compiler) reserveSet(n int) error {
	if !consume(&c.setBudget, n) {
		return ErrTooManySetValues
	}
	return nil
}

func (c *compiler) reserveKeys(n int) bool {
	if n > c.remaining {
		return false
	}
	c.remaining -= n
	return true
}

func (c *compiler) key[T any](key Key[T]) (predicate[T], error) {
	if key.compile == nil {
		return nil, ErrInvalidKey
	}
	if c.depth >= c.maxDepth {
		return nil, ErrNestingTooDeep
	}
	c.depth++
	match, err := key.compile(c)
	c.depth--
	return match, err
}

// Compile validates and snapshots chains into an immutable [Program].
// It preserves chain and key order, including original indices for diagnostics.
// Empty chains are ignored after their mode and status have been validated.
// Zero chains are valid.
// Keys may nest up to 64 levels, counting the outer key and its deepest leaf.
// A program may contain at most 65,536 expanded key occurrences across all chains,
// including repeated occurrences inside shared groups.
// Identical regex patterns and case-insensitive literals share matching data
// within this compilation. Each occurrence still calls its own selector when reached.
// The program retains selectors and custom predicates, including their captured state.
// Callers must not mutate configuration slices while [Compile] reads them.
// Invalid configuration returns a [CompileError] and no partial program.
func Compile[T any](chains ...Chain[T]) (*Program[T], error) {
	return (Compiler{}).Compile(chains...)
}

// MustCompile validates and snapshots chains into an immutable [Program].
// It has the same contracts as [Compile] and panics with the error returned by [Compile] on failure.
func MustCompile[T any](chains ...Chain[T]) *Program[T] {
	program, err := (Compiler{}).Compile(chains...)
	if err != nil {
		panic(err)
	}
	return program
}

// Compile validates and snapshots chains according to the compiler's limits.
// It has the same evaluation, ownership, ordering, and regex-reuse contracts as [Compile].
// Zero limits select defaults. Negative limits return [ErrInvalidLimit].
// Depth or expanded-key exhaustion returns a [CompileError] wrapping
// [ErrNestingTooDeep] or [ErrTooManyKeys], respectively.
// The first chain beyond [Compiler.MaxChains] reports [ErrTooManyChains].
// Operand limits report [ErrPatternTooLarge], [ErrTooManyPatternBytes],
// [ErrRegexTooComplex], or [ErrTooManySetValues] at the key that exceeded the limit.
// Each call uses separate compilation state and returns an independent [Program].
func (c Compiler) Compile[T any](chains ...Chain[T]) (*Program[T], error) {
	state, err := c.start()
	if err != nil {
		return nil, err
	}
	program := new(Program[T])
	if err := state.compile(program, chains); err != nil {
		return nil, err
	}
	return program, nil
}

func (c Compiler) start() (*compiler, error) {
	if c.MaxDepth < 0 || c.MaxKeys < 0 || c.MaxChains < 0 || c.MaxPatternBytes < 0 ||
		c.MaxTotalPatternBytes < 0 || c.MaxRegexCost < 0 || c.MaxSetValues < 0 {
		return nil, ErrInvalidLimit
	}
	if c.MaxDepth == 0 {
		c.MaxDepth = 64
	}
	if c.MaxKeys == 0 {
		c.MaxKeys = defaultMaxKeys
	}
	if c.MaxChains == 0 {
		c.MaxChains = math.MaxInt
	}
	return &compiler{
		maxDepth: c.MaxDepth, remaining: c.MaxKeys, maxChains: c.MaxChains,
		maxPatternBytes: c.MaxPatternBytes, patternBudget: c.MaxTotalPatternBytes,
		regexBudget: c.MaxRegexCost, setBudget: c.MaxSetValues,
	}, nil
}

func (c *compiler) compile[T any](program *Program[T], chains []Chain[T]) error {
	if len(chains) > c.maxChains-c.chains {
		return &CompileError{Chain: c.maxChains, Key: -1, Err: ErrTooManyChains}
	}
	var storage []predicate[T]
	if len(chains) > 1 {
		var count, roots int
		for i := range chains {
			n := len(chains[i].Keys)
			if n > min(c.remaining, defaultMaxKeys)-roots {
				break
			}
			if n != 0 {
				count++
				roots += n
			}
		}
		program.chains = slices.Grow(program.chains, count)
		storage = make([]predicate[T], roots-count)
	}
	start := c.chains
	c.chains += len(chains)
	for offset, chain := range chains {
		i := start + offset
		if chain.Mode != Or && chain.Mode != And {
			return &CompileError{Chain: i, Key: -1, Err: ErrInvalidMode}
		}
		if chain.Status == "" {
			return &CompileError{Chain: i, Key: -1, Err: ErrInvalidStatus}
		}
		if len(chain.Keys) == 0 {
			continue
		}
		if !c.reserveKeys(len(chain.Keys)) {
			return &CompileError{Chain: i, Key: -1, Err: ErrTooManyKeys}
		}
		first, err := c.key(chain.Keys[0])
		if err != nil {
			return &CompileError{Chain: i, Key: 0, Err: err}
		}
		compiled := compiledChain[T]{status: chain.Status, mode: chain.Mode, index: i, first: first}
		if n := len(chain.Keys) - 1; n <= len(storage) {
			compiled.rest, storage = storage[:n:n], storage[n:]
		} else {
			compiled.rest = make([]predicate[T], n)
		}
		for j, key := range chain.Keys[1:] {
			match, err := c.key(key)
			if err != nil {
				return &CompileError{Chain: i, Key: j + 1, Err: err}
			}
			compiled.rest[j] = match
		}
		program.chains = append(program.chains, compiled)
		program.traceSize += len(chain.Keys)
	}
	return nil
}

// Evaluate checks chains in order and returns the first match.
// It returns fallback with [Result.Matched] false and [Result.Chain] -1 when no chain matches.
// Use [Ban] as fallback for the OpenBullet2 default, or pass an existing status to preserve it.
// Keys short-circuit in their original order; skipped selectors are not called.
// A custom predicate error immediately returns the fallback and an [EvalError],
// even if the predicate also returned true.
// Callback panics propagate to the caller.
// Evaluate neither mutates nor retains input and performs no I/O of its own.
// Callers control the behavior and concurrency of their selectors and custom predicates.
// A nil receiver returns [ErrNilProgram].
func (p *Program[T]) Evaluate(input T, fallback Status) (Result, error) {
	result := Result{Status: fallback, Chain: -1}
	if p == nil {
		return result, ErrNilProgram
	}
	for i := range p.chains {
		chain := &p.chains[i]
		matched, err := chain.first(input)
		if err != nil {
			return result, &EvalError{Chain: chain.index, Key: 0, Err: err}
		}
		if len(chain.rest) > 0 && !chain.mode.stops(matched) {
			matched, err = chain.evaluateRest(input)
			if err != nil {
				return result, err
			}
		}
		if matched {
			return Result{Status: chain.status, Matched: true, Chain: chain.index}, nil
		}
	}
	return result, nil
}

// AppendMatches appends every matching chain to dst in declaration order.
// Unlike [Program.Evaluate], it continues after a matching chain.
// Each chain still short-circuits its keys according to its mode.
// No match leaves dst unchanged; there is no fallback result.
// A custom predicate error stops evaluation and returns dst with earlier matches and an [EvalError].
// Capacity for existing entries plus all matches avoids output allocations.
// The returned slice may reuse dst's backing array; callers must exclusively own it during this call.
// Input and callback lifetime and concurrency rules are the same as [Program.Evaluate].
// A nil receiver returns dst and [ErrNilProgram].
func (p *Program[T]) AppendMatches(dst []Result, input T) ([]Result, error) {
	if p == nil {
		return dst, ErrNilProgram
	}
	for i := range p.chains {
		chain := &p.chains[i]
		if len(chain.rest) == 0 {
			matched, err := chain.first(input)
			if err != nil {
				return dst, &EvalError{Chain: chain.index, Key: 0, Err: err}
			}
			if matched {
				dst = append(dst, Result{Status: chain.status, Matched: true, Chain: chain.index})
			}
			continue
		}
		matched, err := chain.first(input)
		if err != nil {
			return dst, &EvalError{Chain: chain.index, Key: 0, Err: err}
		}
		if !chain.mode.stops(matched) {
			matched, err = chain.evaluateRest(input)
			if err != nil {
				return dst, err
			}
		}
		if matched {
			dst = append(dst, Result{Status: chain.status, Matched: true, Chain: chain.index})
		}
	}
	return dst, nil
}

func (m Mode) stops(matched bool) bool {
	return matched == (m == Or)
}

func (c *compiledChain[T]) evaluateRest(input T) (bool, error) {
	if c.mode == And {
		for i, key := range c.rest {
			ok, err := key(input)
			if err != nil {
				return false, &EvalError{Chain: c.index, Key: i + 1, Err: err}
			}
			if !ok {
				return false, nil
			}
		}
		return true, nil
	}
	for i, key := range c.rest {
		ok, err := key(input)
		if err != nil {
			return false, &EvalError{Chain: c.index, Key: i + 1, Err: err}
		}
		if ok {
			return true, nil
		}
	}
	return false, nil
}

// CustomKey creates a key from a caller-owned predicate.
// [Compile] rejects a nil predicate.
// Predicate errors stop evaluation and are returned through [EvalError].
// The predicate must honor the input's lifetime and any concurrent use of the program.
// Its allocation, blocking, and I/O behavior remains the caller's responsibility.
func CustomKey[T any](match func(T) (bool, error)) Key[T] {
	return Key[T]{compile: func(*compiler) (predicate[T], error) {
		if match == nil {
			return nil, ErrInvalidKey
		}
		return match, nil
	}}
}
