package security

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/scrypt"

	"github.com/giannbentley2369-gif/WireguardToProxy/internal/db"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/settings"
)

func TestPythonScryptFormatCompatibility(t *testing.T) {
	// Simulate exact Python hashlib.scrypt encoding: scrypt$16384$8$1$<urlsafe_b64_nopad>$<urlsafe_b64_nopad>
	salt := []byte("0123456789abcdef")
	dk, err := scrypt.Key([]byte("correct-horse-battery"), salt, 16384, 8, 1, 32)
	if err != nil {
		t.Fatal(err)
	}
	pyEncoded := "scrypt$16384$8$1$" +
		base64.RawURLEncoding.EncodeToString(salt) + "$" +
		base64.RawURLEncoding.EncodeToString(dk)

	if !VerifyPassword("correct-horse-battery", pyEncoded) {
		t.Fatal("failed to verify Python-formatted scrypt hash")
	}
	if VerifyPassword("wrong-password", pyEncoded) {
		t.Fatal("accepted wrong password")
	}

	// Verify HashPassword produces exact matching string when given same salt
	goEncoded, err := HashPassword("correct-horse-battery", salt)
	if err != nil {
		t.Fatal(err)
	}
	if goEncoded != pyEncoded {
		t.Fatalf("mismatch:\ngot:  %s\nwant: %s", goEncoded, pyEncoded)
	}
}

func TestAuthSessionAndRateLimiter(t *testing.T) {
	tmp := t.TempDir()
	database, err := db.Open(filepath.Join(tmp, "wgproxy.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	store := settings.NewStore(database)
	secret, err := LoadOrCreateSecret(filepath.Join(tmp, "secret.key"))
	if err != nil {
		t.Fatal(err)
	}
	auth, err := NewAuth(store, secret, "admin", "")
	if err != nil {
		t.Fatal(err)
	}
	if auth.Enabled() {
		t.Fatal("expected auth disabled initially")
	}

	if err := auth.SetPassword("supersecret123"); err != nil {
		t.Fatal(err)
	}
	if !auth.Enabled() {
		t.Fatal("expected auth enabled")
	}
	tok := auth.IssueSession()
	if !auth.SessionValid(tok) {
		t.Fatal("expected issued session to be valid")
	}

	// Changing password invalidates existing session
	if err := auth.SetPassword("anothersecret456"); err != nil {
		t.Fatal(err)
	}
	if auth.SessionValid(tok) {
		t.Fatal("expected old session to be invalidated after password change")
	}

	// Verify /64 IPv6 client key grouping
	k1 := ClientKey("[2001:db8:abcd:1234::1]:54321")
	k2 := ClientKey("[2001:db8:abcd:1234:ffff::99]:12345")
	if k1 != k2 {
		t.Fatalf("expected same /64 bucket, got %s vs %s", k1, k2)
	}
	_ = hmac.New(sha256.New, secret)
}
