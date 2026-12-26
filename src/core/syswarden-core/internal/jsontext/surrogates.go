// Package jsontext checks encoding constraints shared by log and event readers.
package jsontext

import "strconv"

// ValidSurrogates rejects unpaired UTF-16 escapes before encoding/json
// replaces them. Callers must also check raw UTF-8 and JSON syntax.
func ValidSurrogates[T ~[]byte | ~string](data T) bool {
	for i := 0; i < len(data); i++ {
		if data[i] != '\\' {
			continue
		}
		i++
		if i == len(data) {
			return false
		}
		if data[i] != 'u' {
			continue
		}
		if len(data)-i < 5 {
			return false
		}
		code, err := strconv.ParseUint(string(data[i+1:i+5]), 16, 16)
		if err != nil {
			return false
		}
		i += 4
		if code >= 0xdc00 && code <= 0xdfff {
			return false
		}
		if code < 0xd800 || code > 0xdbff {
			continue
		}
		if len(data)-i < 7 || data[i+1] != '\\' || data[i+2] != 'u' {
			return false
		}
		low, err := strconv.ParseUint(string(data[i+3:i+7]), 16, 16)
		if err != nil || low < 0xdc00 || low > 0xdfff {
			return false
		}
		i += 6
	}
	return true
}
