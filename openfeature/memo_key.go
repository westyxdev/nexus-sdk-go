package openfeature

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"slices"
)

// memoKey identifies one evaluation context: the targeting key and every string
// attribute, each length-prefixed so no two different contexts encode alike, the
// attributes in sorted order so map iteration cannot change it. A cohort rule
// reads the attributes, so a context that differs in any of them is a different
// entry - and a different coalesced request.
func memoKey(targetingKey string, attributes map[string]string) string {
	h := sha256.New()
	var n [binary.MaxVarintLen64]byte
	write := func(s string) {
		h.Write(n[:binary.PutUvarint(n[:], uint64(len(s)))])
		h.Write([]byte(s))
	}
	write(targetingKey)
	names := make([]string, 0, len(attributes))
	for name := range attributes {
		names = append(names, name)
	}
	slices.Sort(names)
	h.Write(n[:binary.PutUvarint(n[:], uint64(len(names)))])
	for _, name := range names {
		write(name)
		write(attributes[name])
	}
	return hex.EncodeToString(h.Sum(nil))
}
