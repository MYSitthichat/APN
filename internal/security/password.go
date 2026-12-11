package security

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Permanent passwords are stored as argon2id hashes in the PHC string format:
//
//	$argon2id$v=19$m=65536,t=2,p=2$<salt b64>$<hash b64>
//
// A salted SHA-256 ("sha256s:") costs an attacker who copied peer.json one hash per guess: a
// GPU tries billions a second, so most human passwords fall in minutes. argon2id needs 64 MiB
// and two passes per guess. Hashes written by older versions still verify, and the host
// rewrites them as argon2id at the next correct login (NeedsRehash).

const argon2Prefix = "$argon2id$"

var argon2Params = struct {
	memKiB  uint32
	time    uint32
	threads uint8
	keyLen  uint32
}{memKiB: 64 * 1024, time: 2, threads: 2, keyLen: 32}

// argon2Slots bounds how many argon2id checks run at once: each takes 64 MiB, and anyone who
// can reach the port can ask for one.
var argon2Slots = make(chan struct{}, 2)

// HashPassword hashes a user-chosen permanent password with argon2id and a random 16-byte salt.
func HashPassword(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	p := argon2Params
	argon2Slots <- struct{}{}
	key := argon2.IDKey([]byte(raw), salt, p.time, p.memKiB, p.threads, p.keyLen)
	<-argon2Slots
	enc := base64.RawStdEncoding
	return fmt.Sprintf("%sv=%d$m=%d,t=%d,p=%d$%s$%s", argon2Prefix, argon2.Version, p.memKiB, p.time, p.threads,
		enc.EncodeToString(salt), enc.EncodeToString(key)), nil
}

// NeedsRehash reports a stored password hash weaker than the current argon2id settings.
func NeedsRehash(stored string) bool {
	if stored == "" {
		return false
	}
	ph, ok := parseArgon2(stored)
	if !ok {
		return true
	}
	p := argon2Params
	return ph.mem < p.memKiB || ph.time < p.time || len(ph.key) < int(p.keyLen)
}

type argon2Hash struct {
	mem, time uint32
	threads   uint8
	salt, key []byte
}

// parseArgon2 reads a PHC argon2id string. Costs are bounded so a tampered config file cannot
// make every login allocate gigabytes or spin for minutes.
func parseArgon2(s string) (argon2Hash, bool) {
	if !strings.HasPrefix(s, argon2Prefix) {
		return argon2Hash{}, false
	}
	parts := strings.Split(strings.TrimPrefix(s, argon2Prefix), "$")
	if len(parts) != 4 || parts[0] != "v="+strconv.Itoa(argon2.Version) {
		return argon2Hash{}, false
	}
	var h argon2Hash
	for _, kv := range strings.Split(parts[1], ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return argon2Hash{}, false
		}
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return argon2Hash{}, false
		}
		switch k {
		case "m":
			h.mem = uint32(n)
		case "t":
			h.time = uint32(n)
		case "p":
			if n > 255 {
				return argon2Hash{}, false
			}
			h.threads = uint8(n)
		default:
			return argon2Hash{}, false
		}
	}
	if h.mem < 8*1024 || h.mem > 256*1024 || h.time < 1 || h.time > 10 || h.threads < 1 || h.threads > 8 {
		return argon2Hash{}, false
	}
	enc := base64.RawStdEncoding
	var err error
	if h.salt, err = enc.DecodeString(parts[2]); err != nil || len(h.salt) < 8 || len(h.salt) > 64 {
		return argon2Hash{}, false
	}
	if h.key, err = enc.DecodeString(parts[3]); err != nil || len(h.key) < 16 || len(h.key) > 64 {
		return argon2Hash{}, false
	}
	return h, true
}

func verifyArgon2(presented, stored string) bool {
	h, ok := parseArgon2(stored)
	if !ok {
		return false
	}
	argon2Slots <- struct{}{}
	got := argon2.IDKey([]byte(presented), h.salt, h.time, h.mem, h.threads, uint32(len(h.key)))
	<-argon2Slots
	return subtle.ConstantTimeCompare(got, h.key) == 1
}
