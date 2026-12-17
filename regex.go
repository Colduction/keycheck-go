package keycheck

import (
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode/utf8"
)

type textKind uint8

const (
	textEqual textKind = iota
	textContains
	textPrefix
	textSuffix
	textContainsAny
	textRegex
)

type textTest struct {
	regex              *regexMatcher
	literal            exactLiteral
	alternatives       []exactLiteral
	foldedAlternatives []foldedLiteral
	kind               textKind
	fold               bool
}

type regexMatcher struct {
	re     *regexp.Regexp
	exact  *exactLiteral
	folded *foldedLiteral
}

func (m *regexMatcher) match(value string) bool {
	if m.exact != nil && m.exact.index(value) < 0 || m.folded != nil && !m.folded.contains(value) {
		return false
	}
	return m.re.MatchString(value)
}

func (c *compiler) regexTest(pattern string, ignoreCase bool) (*textTest, error) {
	key := pattern
	cache := &c.regexes
	if ignoreCase {
		cache = &c.foldedRegexes
	} else if trimmed, found := strings.CutPrefix(pattern, "(?i)"); found {
		key, cache = trimmed, &c.foldedRegexes
	}
	if test := (*cache)[key]; test != nil {
		return test, nil
	}
	if ignoreCase {
		pattern = "(?i)" + pattern
	}
	tree, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil, invalidPattern(err)
	}
	if c.regexBudget != 0 {
		cost := regexCost(tree, c.regexBudget)
		if cost < 0 || !consume(&c.regexBudget, cost) {
			return nil, ErrRegexTooComplex
		}
	}
	test, ok := literalTest(tree)
	if !ok {
		re, err := regexp.Compile(pattern)
		if err != nil {
			return nil, invalidPattern(err)
		}
		matcher := &regexMatcher{re: re}
		if !beginsText(tree) {
			prefix, _ := re.LiteralPrefix()
			literal, fold := requiredLiteral(tree)
			if len(literal) > len(prefix) {
				if fold {
					matcher.folded = new(compileFoldedLiteral(literal))
				} else {
					matcher.exact = new(newExactLiteral(literal))
				}
			}
		}
		test = textTest{kind: textRegex, regex: matcher}
	}
	if *cache == nil {
		*cache = make(map[string]*textTest)
	}
	(*cache)[key] = &test
	return &test, nil
}

func invalidPattern(err error) error {
	if parse, ok := errors.AsType[*syntax.Error](err); ok {
		return fmt.Errorf("%w: %s", ErrInvalidPattern, parse.Code)
	}
	return ErrInvalidPattern
}

func regexCost(re *syntax.Regexp, limit int) int {
	if limit <= 0 {
		return -1
	}
	cost, copies := 1, 1
	switch re.Op {
	case syntax.OpLiteral, syntax.OpCharClass:
		cost = max(1, len(re.Rune))
	case syntax.OpConcat:
		cost = 0
	case syntax.OpAlternate:
		cost = len(re.Sub) - 1
	case syntax.OpCapture, syntax.OpStar:
		cost = 2
	case syntax.OpRepeat:
		switch {
		case re.Max == 0:
			return 1
		case re.Max > 0:
			copies, cost = re.Max, re.Max-re.Min
		case re.Min > 0:
			copies, cost = re.Min, 1
		default:
			cost = 2
		}
	}
	if cost > limit {
		return -1
	}
	for _, sub := range re.Sub {
		child := regexCost(sub, (limit-cost)/copies)
		if child < 0 {
			return -1
		}
		cost += child * copies
	}
	return cost
}

func literalTest(re *syntax.Regexp) (textTest, bool) {
	for re.Op == syntax.OpCapture {
		re = re.Sub[0]
	}
	if matchesEmptyAnywhere(re) {
		return textTest{kind: textContains}, true
	}
	if re.Op == syntax.OpAlternate {
		test := textTest{kind: textContainsAny, alternatives: make([]exactLiteral, len(re.Sub))}
		for i, branch := range re.Sub {
			literal, fold, ok := literalParts(concatParts(branch))
			if !ok || i > 0 && fold != test.fold {
				return textTest{}, false
			}
			test.alternatives[i].needle, test.fold = literal, fold
		}
		if test.fold {
			test.foldedAlternatives = make([]foldedLiteral, len(test.alternatives))
			for i, alternative := range test.alternatives {
				test.foldedAlternatives[i] = compileFoldedLiteral(alternative.needle)
			}
			test.alternatives = nil
		} else {
			for i, alternative := range test.alternatives {
				test.alternatives[i] = newExactLiteral(alternative.needle)
			}
		}
		return test, true
	}
	parts := concatParts(re)
	for len(parts) > 1 && matchesEmptyAnywhere(parts[0]) {
		parts = parts[1:]
	}
	for len(parts) > 1 && matchesEmptyAnywhere(parts[len(parts)-1]) {
		parts = parts[:len(parts)-1]
	}
	var begin, end bool
	if len(parts) > 0 && parts[0].Op == syntax.OpBeginText {
		begin, parts = true, parts[1:]
	}
	if len(parts) > 0 && parts[len(parts)-1].Op == syntax.OpEndText {
		end, parts = true, parts[:len(parts)-1]
	}
	literal, fold, ok := literalParts(parts)
	if !ok {
		return textTest{}, false
	}
	test := textTest{kind: textContains, fold: fold, literal: exactLiteral{needle: literal}}
	switch {
	case begin && end:
		test.kind = textEqual
	case begin:
		test.kind = textPrefix
	case end:
		test.kind = textSuffix
	case !fold:
		test.literal = newExactLiteral(literal)
	}
	return test, true
}

func matchesEmptyAnywhere(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpEmptyMatch, syntax.OpStar, syntax.OpQuest:
		return true
	case syntax.OpCapture, syntax.OpPlus:
		return matchesEmptyAnywhere(re.Sub[0])
	case syntax.OpRepeat:
		return re.Min == 0 || matchesEmptyAnywhere(re.Sub[0])
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			if !matchesEmptyAnywhere(sub) {
				return false
			}
		}
		return true
	case syntax.OpAlternate:
		return slices.ContainsFunc(re.Sub, matchesEmptyAnywhere)
	}
	return false
}

func concatParts(re *syntax.Regexp) []*syntax.Regexp {
	for re.Op == syntax.OpCapture {
		re = re.Sub[0]
	}
	if re.Op == syntax.OpConcat {
		return re.Sub
	}
	return []*syntax.Regexp{re}
}

func literalParts(parts []*syntax.Regexp) (literal string, fold, ok bool) {
	var joined strings.Builder
	for _, part := range parts {
		count := 1
		for part.Op == syntax.OpCapture || part.Op == syntax.OpRepeat {
			if part.Op == syntax.OpRepeat {
				if part.Min != part.Max {
					return "", false, false
				}
				count *= part.Min
				if count == 0 {
					break
				}
			}
			part = part.Sub[0]
		}
		if count == 0 || part.Op == syntax.OpEmptyMatch {
			continue
		}
		partFold := part.Flags&syntax.FoldCase != 0
		if part.Op != syntax.OpLiteral || joined.Len() > 0 && partFold != fold || !literalRunes(part.Rune, partFold) {
			return "", false, false
		}
		fold = partFold
		if len(parts) == 1 {
			return strings.Repeat(string(part.Rune), count), fold, true
		}
		joined.Grow(count * len(part.Rune))
		for range count {
			for _, r := range part.Rune {
				joined.WriteRune(r)
			}
		}
	}
	return joined.String(), fold, true
}

func literalRunes(runes []rune, fold bool) bool {
	for _, r := range runes {
		if !utf8.ValidRune(r) || r == utf8.RuneError && !fold {
			return false
		}
	}
	return true
}

func beginsText(re *syntax.Regexp) bool {
	for {
		switch re.Op {
		case syntax.OpBeginText:
			return true
		case syntax.OpCapture, syntax.OpConcat:
			re = re.Sub[0]
		default:
			return false
		}
	}
}

func requiredLiteral(re *syntax.Regexp) (best string, bestFold bool) {
	switch re.Op {
	case syntax.OpLiteral:
		fold := re.Flags&syntax.FoldCase != 0
		if literalRunes(re.Rune, fold) {
			return string(re.Rune), fold
		}
	case syntax.OpCapture, syntax.OpPlus:
		return requiredLiteral(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min > 0 {
			literal, fold := requiredLiteral(re.Sub[0])
			if re.Sub[0].Op == syntax.OpLiteral {
				literal = strings.Repeat(literal, re.Min)
			}
			return literal, fold
		}
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			candidate, fold := requiredLiteral(sub)
			if len(candidate) > len(best) || len(candidate) == len(best) && bestFold && !fold {
				best, bestFold = candidate, fold
			}
		}
	}
	return best, bestFold
}
