// Package speedtest serves speed.corpberry.com: the bytes a browser speed test pulls and pushes.
package speedtest

import (
	"crypto/rand"
	"io"
)

// block is random, so no hop on the path can compress it and inflate the result.
var block = func() []byte {
	b := make([]byte, 1<<20)
	rand.Read(b)
	return b
}()

// WriteN writes n bytes of block, cycling it; it returns early on the first write error.
func WriteN(w io.Writer, n int64) (int64, error) {
	var sent int64
	for sent < n {
		k, err := w.Write(block[:min(int64(len(block)), n-sent)])
		sent += int64(k)
		if err != nil {
			return sent, err
		}
	}
	return sent, nil
}
