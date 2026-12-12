package keycheck

import (
	"reflect"
	"slices"
	"sync"
)

// SetOptions controls membership checks for a comparable value type.
// The zero value uses Go equality and selects the lookup strategy automatically.
// Each key snapshots its options. Callbacks retain their captured state.
type SetOptions[V comparable] struct {
	// IndexThreshold is the minimum number of supplied values for building a map.
	// A negative value forces a scan. A positive value of one indexes every
	// eligible nonempty set. Custom equality, zero-sized values, and values
	// whose comparisons can encounter interfaces always use a scan.
	//
	// Default: automatic selection by size and type when zero.
	IndexThreshold int

	// IndexCapacity hints at the number of distinct values in an indexed set.
	// Positive hints are capped at the argument count. Negative values disable
	// the hint. The index grows to accommodate every distinct value.
	//
	// Default: the smaller of 256 and the argument count when zero.
	IndexCapacity int

	// Normalize transforms each candidate once when compilation first reaches
	// this key within its set budget. The key shares those results across
	// compilations. Each evaluation transforms the selected value once when
	// present, before lookup or [SetOptions.Equal].
	// The callback must be deterministic and safe for concurrent calls.
	// It must leave its input unchanged and avoid recompiling the same key.
	// Its panics propagate.
	//
	// Default: use the original values when nil.
	Normalize func(V) V

	// Equal compares the selected value with one candidate at a time,
	// in declaration order until a match. Missing values skip the callback.
	// The callback must respect the input's lifetime and concurrent use.
	// Its panics propagate.
	//
	// Default: Go equality when nil.
	Equal func(selected, candidate V) bool
}

// InKey matches when a present selected value equals any supplied value.
// The selector runs once per evaluation that reaches this key.
// Missing values and empty sets never match.
// Equality follows Go's == operator, including case-sensitive strings and NaN.
// Values containing interfaces are compared in order. A comparison can panic
// when two interfaces have the same non-comparable dynamic type.
//
// The constructor takes a shallow copy of the arguments.
// Large sets with safe map keys share a read-only index across compilations.
// [Compile] rejects a nil selector and counts every argument, including duplicates,
// against [Compiler.MaxSetValues] each time the key occurs.
// Use [SetOptions.InKey] for custom equality or lookup tuning.
func InKey[T any, V comparable](left Selector[T, V], values ...V) Key[T] {
	return SetOptions[V]{}.key(left, values, true)
}

// NotInKey matches when a present selected value differs from every supplied value.
// An empty set matches every present value. Missing values never match.
// Selection, equality, ownership, and compilation follow [InKey].
func NotInKey[T any, V comparable](left Selector[T, V], values ...V) Key[T] {
	return SetOptions[V]{}.key(left, values, false)
}

// InKey constructs a membership check with the configured equality and index.
// Presence, ownership, and compilation follow [InKey].
func (o SetOptions[V]) InKey[T any](left Selector[T, V], values ...V) Key[T] {
	return o.key(left, values, true)
}

// NotInKey constructs an exclusion check with the configured equality and index.
// Presence, ownership, and compilation follow [NotInKey].
func (o SetOptions[V]) NotInKey[T any](left Selector[T, V], values ...V) Key[T] {
	return o.key(left, values, false)
}

func (o SetOptions[V]) key[T any](left Selector[T, V], values []V, want bool) Key[T] {
	if left == nil {
		return invalidKey[T](ErrInvalidKey)
	}
	n := len(values)
	snapshot := slices.Clone(values)
	indexed := o.Equal == nil && o.useIndex(n)
	var match predicate[T]
	var prepare func() predicate[T]
	if indexed || o.Normalize != nil {
		prepare = sync.OnceValue(func() predicate[T] {
			selector := left
			if normalize := o.Normalize; normalize != nil {
				for i, value := range snapshot {
					snapshot[i] = normalize(value)
				}
				selector = func(input T) (V, bool) {
					value, present := left(input)
					if present {
						value = normalize(value)
					}
					return value, present
				}
			}
			return o.setPredicate(selector, snapshot, want, indexed)
		})
	} else {
		match = o.setPredicate(left, snapshot, want, false)
	}
	return Key[T]{compile: func(c *compiler) (predicate[T], error) {
		if err := c.reserveSet(n); err != nil {
			return nil, err
		}
		if prepare != nil {
			return prepare(), nil
		}
		return match, nil
	}}
}

func (o SetOptions[V]) setPredicate[T any](left Selector[T, V], values []V, want, indexed bool) predicate[T] {
	if equal := o.Equal; equal != nil {
		return func(input T) (bool, error) {
			value, present := left(input)
			if !present {
				return false, nil
			}
			for _, candidate := range values {
				if equal(value, candidate) {
					return want, nil
				}
			}
			return !want, nil
		}
	}
	if !indexed {
		return func(input T) (bool, error) {
			value, present := left(input)
			return present && slices.Contains(values, value) == want, nil
		}
	}
	hint := o.IndexCapacity
	if hint == 0 {
		hint = 256
	}
	index := make(map[V]struct{}, min(len(values), max(0, hint)))
	for _, value := range values {
		if value == value {
			index[value] = struct{}{}
		}
	}
	return func(input T) (bool, error) {
		value, present := left(input)
		if !present {
			return false, nil
		}
		_, found := index[value]
		return found == want, nil
	}
}

func (o SetOptions[V]) useIndex(n int) bool {
	if n == 0 || o.IndexThreshold < 0 {
		return false
	}
	t := reflect.TypeFor[V]()
	threshold := o.IndexThreshold
	if threshold == 0 {
		switch t.Kind() {
		case reflect.String:
			threshold = 8
		case reflect.Float32, reflect.Float64:
			threshold = 48
		default:
			threshold = 16
		}
	}
	return n >= threshold && t.Size() != 0 && strictlyComparable(t)
}

func strictlyComparable(t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Interface:
		return false
	case reflect.Array:
		return t.Len() == 0 || strictlyComparable(t.Elem())
	case reflect.Struct:
		for field := range t.Fields() {
			if field.Type.Size() != 0 && !strictlyComparable(field.Type) {
				return false
			}
		}
	}
	return true
}
