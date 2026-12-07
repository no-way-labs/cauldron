// Package ident generates Cauldron's human-readable nicks and high-entropy
// room passwords.
package ident

import (
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"strconv"
	"strings"
)

//go:embed wordlist.txt
var wordlistData string

var words = loadWords()

func loadWords() []string {
	clean := strings.TrimSuffix(wordlistData, "\n")
	if strings.ContainsRune(clean, '\r') {
		panic("ident: wordlist contains CR bytes")
	}
	loaded := strings.Split(clean, "\n")
	if len(loaded) != 787 {
		panic(fmt.Sprintf("ident: wordlist has %d entries, want 787", len(loaded)))
	}
	for _, word := range loaded {
		if word == "" {
			panic("ident: wordlist contains an empty entry")
		}
	}
	return loaded
}

// Generate returns a compact display identifier word-word-word-N using the
// embedded 787-word list (<= 32 bytes, suitable for display nicknames).
func Generate() ([]byte, error) {
	return GenerateFrom(rand.Reader)
}

// GenerateFrom injects randomness for deterministic nick tests.
func GenerateFrom(random io.Reader) ([]byte, error) {
	if random == nil {
		return nil, fmt.Errorf("ident: nil randomness source")
	}
	indexes := [3]int{}
	for i := range indexes {
		value, err := rand.Int(random, big.NewInt(int64(len(words))))
		if err != nil {
			return nil, fmt.Errorf("ident: choose word %d: %w", i+1, err)
		}
		indexes[i] = int(value.Int64())
	}
	number, err := rand.Int(random, big.NewInt(100))
	if err != nil {
		return nil, fmt.Errorf("ident: choose number: %w", err)
	}
	result := make([]byte, 0, len(words[indexes[0]])+len(words[indexes[1]])+len(words[indexes[2]])+6)
	result = append(result, words[indexes[0]]...)
	result = append(result, '-')
	result = append(result, words[indexes[1]]...)
	result = append(result, '-')
	result = append(result, words[indexes[2]]...)
	result = append(result, '-')
	result = strconv.AppendInt(result, number.Int64(), 10)
	return result, nil
}

// GeneratePassword returns a high-entropy room password combining six
// independently chosen words from the 787-word list and 32 bits of hex
// randomness (~89.7 bits of entropy) for offline HNDL resistance alongside
// Argon2id and ML-KEM-1024.
func GeneratePassword() ([]byte, error) {
	return GeneratePasswordFrom(rand.Reader)
}

// GeneratePasswordFrom injects randomness for deterministic password tests.
func GeneratePasswordFrom(random io.Reader) ([]byte, error) {
	if random == nil {
		return nil, fmt.Errorf("ident: nil randomness source")
	}
	const wordCount = 6
	chosen := make([]string, wordCount)
	totalLen := wordCount + 8 // hyphens + 8 hex chars
	for i := range chosen {
		value, err := rand.Int(random, big.NewInt(int64(len(words))))
		if err != nil {
			return nil, fmt.Errorf("ident: choose password word %d: %w", i+1, err)
		}
		chosen[i] = words[int(value.Int64())]
		totalLen += len(chosen[i])
	}
	var suffix [4]byte
	if _, err := io.ReadFull(random, suffix[:]); err != nil {
		return nil, fmt.Errorf("ident: choose password suffix: %w", err)
	}
	result := make([]byte, 0, totalLen)
	for i, w := range chosen {
		if i > 0 {
			result = append(result, '-')
		}
		result = append(result, w...)
	}
	result = append(result, '-')
	var encoded [8]byte
	hex.Encode(encoded[:], suffix[:])
	result = append(result, encoded[:]...)
	return result, nil
}

func WordCount() int { return len(words) }
