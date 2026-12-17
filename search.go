package keycheck

import (
	"math/bits"
	"strings"
)

const (
	lowBits   = 0x0101010101010101
	highBits  = 0x8080808080808080
	twoWayMin = 64
)

var byteRank = [256]uint8{
	55, 52, 51, 50, 49, 48, 47, 46, 45, 103, 242, 66, 67, 229, 44, 43,
	42, 41, 40, 39, 38, 37, 36, 35, 34, 33, 56, 32, 31, 30, 29, 28,
	255, 148, 164, 149, 136, 160, 155, 173, 221, 222, 134, 122, 232, 202, 215, 224,
	208, 220, 204, 187, 183, 179, 177, 168, 178, 200, 226, 195, 154, 184, 174, 126,
	120, 191, 157, 194, 170, 189, 162, 161, 150, 193, 142, 137, 171, 176, 185, 167,
	186, 112, 175, 192, 188, 156, 140, 143, 123, 133, 128, 147, 138, 146, 114, 223,
	151, 249, 216, 238, 236, 253, 227, 218, 230, 247, 135, 180, 241, 233, 246, 244,
	231, 139, 245, 243, 251, 235, 201, 196, 240, 214, 152, 182, 205, 181, 127, 27,
	212, 211, 210, 213, 228, 197, 169, 159, 131, 172, 105, 80, 98, 96, 97, 81,
	207, 145, 116, 115, 144, 130, 153, 121, 107, 132, 109, 110, 124, 111, 82, 108,
	118, 141, 113, 129, 119, 125, 165, 117, 92, 106, 83, 72, 99, 93, 65, 79,
	166, 237, 163, 199, 190, 225, 209, 203, 198, 217, 219, 206, 234, 248, 158, 239,
	255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
	255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
	255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
	255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
}

type exactLiteral struct {
	needle string
	rare   int
}

func newExactLiteral(needle string) exactLiteral {
	var rare int
	for i := 1; i < len(needle); i++ {
		if byteRank[needle[i]] < byteRank[needle[rare]] {
			rare = i
		}
	}
	return exactLiteral{needle: needle, rare: rare}
}

func (l exactLiteral) index(s string) int {
	needle := l.needle
	n := len(needle)
	switch {
	case n == 0:
		return 0
	case n == 1:
		return strings.IndexByte(s, needle[0])
	case n >= len(s):
		if s == needle {
			return 0
		}
		return -1
	}
	last := len(s) - n
	first, final := needle[0], needle[n-1]
	var fails int
	for i := 0; i <= last; {
		o := strings.IndexByte(s[i+l.rare:last+l.rare+1], needle[l.rare])
		if o < 0 {
			return -1
		}
		i += o
		if s[i] == first && s[i+n-1] == final && s[i:i+n] == needle {
			return i
		}
		i++
		fails++
		if overBudget(fails, n, i, 5) {
			return l.indexWords(s, i)
		}
	}
	return -1
}

func (l exactLiteral) indexWords(s string, i int) int {
	needle := l.needle
	n := len(needle)
	last := len(s) - n
	head := wordHead(needle)
	firsts, finals := lowBits*uint64(needle[head]), lowBits*uint64(needle[n-1])
	heads, tails := s[head:], s[n-1:]
	start := i
	var fails int
	for ; i <= last-7; i += 8 {
		skip, flags := wordCandidates(heads[i:], tails[i:], firsts, finals, 0, 0)
		i += skip
		if flags == 0 {
			break
		}
		for ; flags != 0; flags &= flags - 1 {
			j := i + bits.TrailingZeros64(flags)>>3
			if s[j:j+n] == needle {
				return j
			}
			fails++
		}
		if overBudget(fails, n, i-start, 3) {
			if n >= twoWayMin {
				return indexTwoWay(s, needle, i+8)
			}
			if j := strings.Index(s[i+8:], needle); j >= 0 {
				return i + 8 + j
			}
			return -1
		}
	}
	for ; i <= last; i++ {
		if s[i:i+n] == needle {
			return i
		}
	}
	return -1
}

func wordHead(needle string) int {
	if len(needle) > 2 && needle[0] == needle[len(needle)-1] {
		return 1
	}
	return 0
}

func wordCandidates(heads, tails string, firsts, finals, firstMask, finalMask uint64) (int, uint64) {
	heads = heads[:len(tails)]
	var i int
	for ; i <= len(tails)-16; i += 16 {
		a, b := heads[i:i+16], tails[i:i+16]
		low := ((loadWord(a) | firstMask) ^ firsts) | ((loadWord(b) | finalMask) ^ finals)
		high := ((loadWord(a[8:]) | firstMask) ^ firsts) | ((loadWord(b[8:]) | finalMask) ^ finals)
		left, right := (low-lowBits)&^low, (high-lowBits)&^high
		if (left|right)&highBits != 0 {
			if left&highBits != 0 {
				return i, left & highBits
			}
			return i + 8, right & highBits
		}
	}
	if i <= len(tails)-8 {
		z := ((loadWord(heads[i:]) | firstMask) ^ firsts) | ((loadWord(tails[i:]) | finalMask) ^ finals)
		if flags := (z - lowBits) &^ z & highBits; flags != 0 {
			return i, flags
		}
		i += 8
	}
	return i, 0
}

func indexTwoWay(s, needle string, start int) int {
	n := len(needle)
	if start > len(s)-n {
		return -1
	}
	cut, period := maximalSuffix(needle, false)
	if other, shift := maximalSuffix(needle, true); other > cut {
		cut, period = other, shift
	}
	var known, overlap int
	if needle[:cut] == needle[period:period+cut] {
		overlap = n - period
	} else {
		period = max(cut, n-cut) + 1
	}
	for start <= len(s)-n {
		i := max(cut, known)
		for i < n && s[start+i] == needle[i] {
			i++
		}
		if i < n {
			start += i - cut + 1
			known = 0
			continue
		}
		if known >= cut || s[start+known:start+cut] == needle[known:cut] {
			return start
		}
		start += period
		known = overlap
	}
	return -1
}

func maximalSuffix(needle string, reverse bool) (int, int) {
	var best, offset int
	next, period := 1, 1
	for next+offset < len(needle) {
		a, b := needle[best+offset], needle[next+offset]
		switch {
		case a == b:
			offset++
			if offset == period {
				next += period
				offset = 0
			}
		case (a < b) != reverse:
			best = next
			next++
			offset, period = 0, 1
		default:
			next += offset + 1
			period = next - best
			offset = 0
		}
	}
	return best, period
}

func loadWord(s string) uint64 {
	_ = s[7]
	return uint64(s[0]) | uint64(s[1])<<8 | uint64(s[2])<<16 | uint64(s[3])<<24 |
		uint64(s[4])<<32 | uint64(s[5])<<40 | uint64(s[6])<<48 | uint64(s[7])<<56
}

func overBudget(fails, size, scanned, shift int) bool {
	return uint(fails)*(1+uint(size)>>shift) > 4+uint(scanned)>>shift
}
