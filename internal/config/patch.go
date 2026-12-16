package config

import "strings"

const unmatched = -1

// re-emitting drops blank lines and requotes flow scalars, so keep each original line the edit didn't touch
func patchLines(original, before, after []byte) []byte {
	originalLines := strings.Split(string(original), "\n")
	beforeLines := strings.Split(string(before), "\n")
	afterLines := strings.Split(string(after), "\n")
	originalOf := alignLines(beforeLines, originalLines)
	afterOf := alignLines(beforeLines, afterLines)
	var patched []string
	nextOriginal, nextAfter, changing := 0, 0, false
	for start := 0; start < len(beforeLines); {
		end, originalEnd := unitAt(originalOf, start, len(originalLines))
		switch {
		case unchanged(afterOf, start, end):
			patched = append(patched, afterLines[nextAfter:afterOf[start]]...)
			patched = append(patched, originalLines[nextOriginal:originalEnd]...)
			nextAfter, changing = afterOf[end-1]+1, false
		case !changing && originalOf[start] != unmatched:
			patched = append(patched, originalLines[nextOriginal:originalOf[start]]...)
			changing = true
		default:
			changing = true
		}
		start, nextOriginal = end, originalEnd
	}
	patched = append(patched, afterLines[nextAfter:]...)
	patched = append(patched, originalLines[nextOriginal:]...)
	return []byte(strings.Join(patched, "\n"))
}

func unitAt(originalOf []int, start, originalLength int) (end, originalEnd int) {
	if originalOf[start] != unmatched {
		return start + 1, originalOf[start] + 1
	}
	end = start + 1
	for end < len(originalOf) && originalOf[end] == unmatched {
		end++
	}
	if end == len(originalOf) {
		return end, originalLength
	}
	return end, originalOf[end]
}

func unchanged(afterOf []int, start, end int) bool {
	for line := start; line < end; line++ {
		if afterOf[line] == unmatched || (line > start && afterOf[line] != afterOf[line-1]+1) {
			return false
		}
	}
	return true
}

// shortcut: O(n·m) memory longest common subsequence, fine for config-sized files; switch to Myers diff past a few thousand lines
func alignLines(x, y []string) []int {
	lengths := make([][]int, len(x)+1)
	for i := range lengths {
		lengths[i] = make([]int, len(y)+1)
	}
	for i := len(x) - 1; i >= 0; i-- {
		for j := len(y) - 1; j >= 0; j-- {
			if x[i] == y[j] {
				lengths[i][j] = lengths[i+1][j+1] + 1
			} else {
				lengths[i][j] = max(lengths[i+1][j], lengths[i][j+1])
			}
		}
	}
	matches := make([]int, len(x))
	for i := range matches {
		matches[i] = unmatched
	}
	for i, j := 0, 0; i < len(x) && j < len(y); {
		switch {
		case x[i] == y[j]:
			matches[i] = j
			i++
			j++
		case lengths[i+1][j] >= lengths[i][j+1]:
			i++
		default:
			j++
		}
	}
	return matches
}
