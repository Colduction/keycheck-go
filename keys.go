package keycheck

import (
	"cmp"
	"slices"
	"strings"
	"unsafe"
)

// StringKey compares a selected string or byte slice with a string pattern.
// Both operands may have defined types.
// Evaluation borrows selected bytes without copying them.
// Keep those bytes unchanged until evaluation returns.
// It supports [EqualTo], [NotEqualTo], [Contains], [DoesNotContain], [Exists],
// [DoesNotExist], [MatchesRegex], [DoesNotMatchRegex], [StartsWith],
// [DoesNotStartWith], [EndsWith], and [DoesNotEndWith].
// Comparisons are case-sensitive unless [IgnoreCase] is supplied.
// Regular expressions use Go's regular-expression syntax.
// [IgnoreCase] parses the pattern as if it began with (?i).
// Case-insensitive literal searches use Unicode simple folding with linear-time matching.
// A missing value matches only [DoesNotExist].
// A nil slice reported as present compares like an empty string.
// [Exists] and [DoesNotExist] ignore the pattern and valid text options without retaining the pattern.
// Options are copied into the key's configuration before returning.
// [Compile] reports a nil selector, unsupported operator, invalid option, or invalid pattern.
func StringKey[T any, V ~string | ~[]byte, R ~string](left Selector[T, V], op Operator, right R, options ...TextOption) Key[T] {
	return textKey(left, op, right, options)
}

// BytesKey compares the bytes selected by left with a private copy of right made before returning.
// It accepts byte slice types, including defined types.
// It supports the same operators, text options, and presence rules as [StringKey].
// [Exists] and [DoesNotExist] ignore right and valid text options without copying or retaining right.
// A nil slice reported as present is an empty present value.
// Evaluation borrows selected bytes only for the duration of the call.
// [Compile] reports a nil selector, unsupported operator, invalid option, or invalid pattern.
func BytesKey[T any, V ~[]byte](left Selector[T, V], op Operator, right V, options ...TextOption) Key[T] {
	return textKey(left, op, right, options)
}

func invalidKey[T any](err error) Key[T] {
	return Key[T]{compile: func(*compiler) (predicate[T], error) { return nil, err }}
}

func presenceKey[T, V any](left Selector[T, V], want bool) Key[T] {
	return CustomKey(func(input T) (bool, error) {
		_, present := left(input)
		return present == want, nil
	})
}

func textKey[T any, V, R ~string | ~[]byte](left Selector[T, V], op Operator, right R, options []TextOption) Key[T] {
	if left == nil {
		return invalidKey[T](ErrInvalidKey)
	}
	fold, err := parseTextOptions(options)
	if err != nil {
		return invalidKey[T](err)
	}
	var kind textKind
	switch op {
	case Exists, DoesNotExist:
		return presenceKey(left, op == Exists)
	case EqualTo, NotEqualTo:
		kind = textEqual
	case Contains, DoesNotContain:
		kind = textContains
	case StartsWith, DoesNotStartWith:
		kind = textPrefix
	case EndsWith, DoesNotEndWith:
		kind = textSuffix
	case MatchesRegex, DoesNotMatchRegex:
		pattern := string(right)
		return Key[T]{compile: func(c *compiler) (predicate[T], error) {
			if err := c.reservePattern(len(pattern)); err != nil {
				return nil, err
			}
			test, err := c.regexTest(pattern, fold)
			if err != nil {
				return nil, err
			}
			return c.textPredicate(left, test, op == MatchesRegex), nil
		}}
	default:
		return invalidKey[T](ErrInvalidOperator)
	}
	want := op == EqualTo || op == Contains || op == StartsWith || op == EndsWith
	needle := string(right)
	if !fold {
		literal := exactLiteral{needle: needle}
		if kind == textContains {
			literal = newExactLiteral(needle)
		}
		match := exactPredicate(left, kind, literal, want)
		size := len(needle)
		return Key[T]{compile: func(c *compiler) (predicate[T], error) {
			return match, c.reservePattern(size)
		}}
	}
	return Key[T]{compile: func(c *compiler) (predicate[T], error) {
		if err := c.reservePattern(len(needle)); err != nil {
			return nil, err
		}
		return c.foldedPredicate(left, kind, needle, want), nil
	}}
}

func (c *compiler) textPredicate[T any, V ~string | ~[]byte](left Selector[T, V], test *textTest, want bool) predicate[T] {
	if test.kind == textRegex {
		regex := test.regex
		return func(input T) (bool, error) {
			value, present := left(input)
			return present && regex.match(borrowString(value)) == want, nil
		}
	}
	if test.kind == textContainsAny {
		if test.fold {
			alternatives := test.foldedAlternatives
			return func(input T) (bool, error) {
				value, present := left(input)
				if !present {
					return false, nil
				}
				text := borrowString(value)
				for i := range alternatives {
					if alternatives[i].contains(text) {
						return want, nil
					}
				}
				return !want, nil
			}
		}
		alternatives := test.alternatives
		return func(input T) (bool, error) {
			value, present := left(input)
			if !present {
				return false, nil
			}
			text := borrowString(value)
			for _, alternative := range alternatives {
				if alternative.index(text) >= 0 {
					return want, nil
				}
			}
			return !want, nil
		}
	}
	if test.fold {
		return c.foldedPredicate(left, test.kind, test.literal.needle, want)
	}
	return exactPredicate(left, test.kind, test.literal, want)
}

func (c *compiler) foldedPredicate[T any, V ~string | ~[]byte](left Selector[T, V], kind textKind, right string, want bool) predicate[T] {
	folded := c.folded[right]
	if folded == nil {
		folded = new(compileFoldedComparison(right))
		if c.folded == nil {
			c.folded = make(map[string]*foldedLiteral)
		}
		c.folded[right] = folded
	}
	if kind == textContains && folded.failure == nil {
		folded.prepareSearch()
	}
	switch kind {
	case textEqual:
		return func(input T) (bool, error) {
			value, present := left(input)
			return present && folded.equal(borrowString(value)) == want, nil
		}
	case textPrefix:
		return func(input T) (bool, error) {
			value, present := left(input)
			return present && folded.hasPrefix(borrowString(value)) == want, nil
		}
	case textSuffix:
		return func(input T) (bool, error) {
			value, present := left(input)
			return present && folded.hasSuffix(borrowString(value)) == want, nil
		}
	default:
		return func(input T) (bool, error) {
			value, present := left(input)
			return present && folded.contains(borrowString(value)) == want, nil
		}
	}
}

func exactPredicate[T any, V ~string | ~[]byte](left Selector[T, V], kind textKind, exact exactLiteral, want bool) predicate[T] {
	right := exact.needle
	switch kind {
	case textEqual:
		return func(input T) (bool, error) {
			value, present := left(input)
			return present && (borrowString(value) == right) == want, nil
		}
	case textPrefix:
		return func(input T) (bool, error) {
			value, present := left(input)
			return present && strings.HasPrefix(borrowString(value), right) == want, nil
		}
	case textSuffix:
		return func(input T) (bool, error) {
			value, present := left(input)
			return present && strings.HasSuffix(borrowString(value), right) == want, nil
		}
	default:
		return func(input T) (bool, error) {
			value, present := left(input)
			return present && (exact.index(borrowString(value)) >= 0) == want, nil
		}
	}
}

func borrowString[V ~string | ~[]byte](value V) string {
	if unsafe.Sizeof(value) == unsafe.Sizeof("") {
		return string(value)
	}
	return unsafe.String(unsafe.SliceData([]byte(value)), len(value))
}

// IntKey compares the integer selected by left with right.
// It accepts all signed and unsigned integer types, including defined types and pointer-sized integers.
// It supports [EqualTo], [NotEqualTo], [LessThan], [LessThanOrEqualTo],
// [GreaterThan], and [GreaterThanOrEqualTo].
// Missing values do not match any operator.
// [Compile] reports a nil selector or unsupported operator.
func IntKey[T any, V ~int | ~int8 | ~int16 | ~int32 | ~int64 | ~uint | ~uint8 | ~uint16 | ~uint32 | ~uint64 | ~uintptr](left Selector[T, V], op Operator, right V) Key[T] {
	return orderedKey(left, op, right)
}

// FloatKey compares the floating-point value selected by left with right.
// It accepts both floating-point types, including defined types, without widening values.
// It supports the same operators and presence rules as [IntKey].
// Comparisons use Go's native operators, including their NaN and infinity behavior,
// rather than OpenBullet2's epsilon-based equality and inequality.
// [Compile] reports a nil selector or unsupported operator.
func FloatKey[T any, V ~float32 | ~float64](left Selector[T, V], op Operator, right V) Key[T] {
	return orderedKey(left, op, right)
}

func orderedKey[T any, V cmp.Ordered](left Selector[T, V], op Operator, right V) Key[T] {
	if left == nil {
		return invalidKey[T](ErrInvalidKey)
	}
	switch op {
	case EqualTo:
		return CustomKey(func(input T) (bool, error) {
			value, present := left(input)
			return value == right && present, nil
		})
	case NotEqualTo:
		return CustomKey(func(input T) (bool, error) {
			value, present := left(input)
			return value != right && present, nil
		})
	case LessThan:
		return CustomKey(func(input T) (bool, error) {
			value, present := left(input)
			return value < right && present, nil
		})
	case LessThanOrEqualTo:
		return CustomKey(func(input T) (bool, error) {
			value, present := left(input)
			return value <= right && present, nil
		})
	case GreaterThan:
		return CustomKey(func(input T) (bool, error) {
			value, present := left(input)
			return value > right && present, nil
		})
	case GreaterThanOrEqualTo:
		return CustomKey(func(input T) (bool, error) {
			value, present := left(input)
			return value >= right && present, nil
		})
	default:
		return invalidKey[T](ErrInvalidOperator)
	}
}

// BoolKey compares the boolean selected by left with right using [Is] or [IsNot].
// It accepts boolean types, including defined types.
// Missing values do not match either operator.
// [Compile] reports a nil selector or unsupported operator.
func BoolKey[T any, V ~bool](left Selector[T, V], op Operator, right V) Key[T] {
	if op == IsNot {
		right = !right
	}
	if left == nil {
		return invalidKey[T](ErrInvalidKey)
	}
	if op != Is && op != IsNot {
		return invalidKey[T](ErrInvalidOperator)
	}
	return CustomKey(func(input T) (bool, error) {
		value, present := left(input)
		return value == right && present, nil
	})
}

// ListKey compares the list selected by left with right.
// It accepts slice types with comparable elements, including defined slice and element types.
// It supports [Contains], [DoesNotContain], [Exists], and [DoesNotExist].
// Membership uses Go equality; string comparisons are case-sensitive.
// Interface comparisons can panic when equal dynamic types are not comparable.
// A missing value matches only [DoesNotExist]; a nil slice reported as present exists.
// [Exists] and [DoesNotExist] ignore right and do not retain it.
// Evaluation borrows the selected list only for the duration of the call.
// [Compile] reports a nil selector or unsupported operator.
func ListKey[T any, S ~[]V, V comparable](left Selector[T, S], op Operator, right V) Key[T] {
	if left == nil {
		return invalidKey[T](ErrInvalidKey)
	}
	switch op {
	case Exists, DoesNotExist:
		return presenceKey(left, op == Exists)
	case Contains, DoesNotContain:
		want := op == Contains
		return CustomKey(func(input T) (bool, error) {
			value, present := left(input)
			return present && slices.Contains(value, right) == want, nil
		})
	default:
		return invalidKey[T](ErrInvalidOperator)
	}
}

// DictionaryKey compares the dictionary selected by left with right.
// It accepts map types whose keys and values share one comparable type, including defined types.
// It supports [HasKey], [DoesNotHaveKey], [HasValue], [DoesNotHaveValue],
// [Exists], and [DoesNotExist].
// Keys and values use Go equality; string comparisons are case-sensitive.
// Interface comparisons and map lookups can panic for non-comparable dynamic values.
// Existence checks concern the dictionary itself, not an entry named by right.
// A missing value matches only [DoesNotExist]; a nil map reported as present exists.
// [Exists] and [DoesNotExist] ignore right and do not retain it.
// Evaluation borrows the selected map only for the duration of the call.
// [Compile] reports a nil selector or unsupported operator.
func DictionaryKey[T any, M ~map[V]V, V comparable](left Selector[T, M], op Operator, right V) Key[T] {
	if left == nil {
		return invalidKey[T](ErrInvalidKey)
	}
	switch op {
	case Exists, DoesNotExist:
		return presenceKey(left, op == Exists)
	case HasKey, DoesNotHaveKey:
		want := op == HasKey
		return CustomKey(func(input T) (bool, error) {
			value, present := left(input)
			if !present {
				return false, nil
			}
			_, found := value[right]
			return found == want, nil
		})
	case HasValue, DoesNotHaveValue:
		want := op == HasValue
		return CustomKey(func(input T) (bool, error) {
			value, present := left(input)
			if !present {
				return false, nil
			}
			for _, item := range value {
				if item == right {
					return want, nil
				}
			}
			return !want, nil
		})
	default:
		return invalidKey[T](ErrInvalidOperator)
	}
}
