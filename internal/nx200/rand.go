package nx200

import (
	crand "crypto/rand"
	"encoding/binary"
	"time"
)

// rand01 returns a random float in [0,1), backed by crypto/rand.
func rand01() float64 {
	var b [8]byte
	if _, err := crand.Read(b[:]); err != nil {
		binary.BigEndian.PutUint64(b[:], uint64(time.Now().UnixNano()))
	}
	u := binary.BigEndian.Uint64(b[:]) >> 11 // 53 bits
	return float64(u) / 9007199254740992.0
}

// nowMillis mirrors Date.now().
func nowMillis() int64 {
	return time.Now().UnixNano() / int64(time.Millisecond)
}
