package security

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestArgon2Password(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=2,p=2$") {
		t.Fatalf("hash %q", h)
	}
	if !VerifyToken("correct horse battery", h) {
		t.Fatal("right password refused")
	}
	if VerifyToken("correct horse batterY", h) || VerifyToken("", h) {
		t.Fatal("wrong password accepted")
	}
	h2, _ := HashPassword("correct horse battery")
	if h == h2 {
		t.Fatal("same salt twice")
	}
	if NeedsRehash(h) {
		t.Fatal("a fresh hash needs rehash")
	}
	if p, _ := HashPassword(""); p != "" {
		t.Fatal("empty password hashed")
	}
}

// Hashes written by older versions keep working and are marked for upgrade.
func TestLegacySaltedSHA256StillVerifies(t *testing.T) {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	saltHex := hex.EncodeToString(salt)
	sum := sha256.Sum256([]byte(saltHex + ":old-password"))
	old := "sha256s:" + saltHex + ":" + hex.EncodeToString(sum[:])
	if !VerifyToken("old-password", old) || VerifyToken("other", old) {
		t.Fatal("legacy salted hash")
	}
	if !NeedsRehash(old) {
		t.Fatal("legacy hash not marked for rehash")
	}
}

// A config file edited to ask for absurd costs or malformed values is refused, not run.
func TestArgon2RejectsBadParams(t *testing.T) {
	good, _ := HashPassword("pw")
	parts := strings.Split(good, "$") // "", argon2id, v=19, params, salt, key
	bad := []string{
		"$argon2id$v=19$m=4194304,t=2,p=2$" + parts[4] + "$" + parts[5], // 4 GiB
		"$argon2id$v=19$m=65536,t=1000,p=2$" + parts[4] + "$" + parts[5],
		"$argon2id$v=19$m=65536,t=2,p=0$" + parts[4] + "$" + parts[5],
		"$argon2id$v=16$m=65536,t=2,p=2$" + parts[4] + "$" + parts[5],
		"$argon2id$v=19$m=65536,t=2,p=2,x=1$" + parts[4] + "$" + parts[5],
		"$argon2id$v=19$m=65536,t=2,p=2$!!$" + parts[5],
		"$argon2id$v=19$m=65536,t=2,p=2$" + parts[4],
	}
	for _, b := range bad {
		if VerifyToken("pw", b) {
			t.Errorf("accepted %q", b)
		}
		if _, ok := parseArgon2(b); ok {
			t.Errorf("parsed %q", b)
		}
	}
}

func FuzzParseArgon2(f *testing.F) {
	good, _ := HashPassword("pw")
	f.Add(good)
	f.Add("$argon2id$v=19$m=65536,t=2,p=2$AAAA$BBBB")
	f.Add("sha256s:abc:def")
	f.Fuzz(func(t *testing.T, s string) {
		h, ok := parseArgon2(s)
		if ok && (h.mem > 256*1024 || h.time > 10 || h.threads > 8 || len(h.key) > 64) {
			t.Fatalf("unbounded cost parsed from %q", s)
		}
	})
}
