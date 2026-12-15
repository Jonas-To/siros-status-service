package main

import (
	"crypto/elliptic"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
)

// The fixtures exist so the Rust crate can be checked against tokens this Go
// code really issued. A generator that quietly emitted a token signed under
// the wrong algorithm, or one its own JWKS could not verify, would make every
// test on the other side of that boundary meaningless while still passing.
// So each fixture is round-tripped here: parsed, verified against the key set
// shipped beside it, and checked for the algorithm it is supposed to carry.
func TestWriteProducesVerifiableFixtures(t *testing.T) {
	for _, f := range fixtures {
		t.Run(f.alg, func(t *testing.T) {
			dir := t.TempDir()
			if err := write(dir, f); err != nil {
				t.Fatalf("write: %v", err)
			}

			tokenPath := filepath.Join(dir, "token"+f.suffix+".txt")
			raw, err := os.ReadFile(tokenPath)
			if err != nil {
				t.Fatalf("read token: %v", err)
			}
			token := strings.TrimSpace(string(raw))

			jwksRaw, err := os.ReadFile(filepath.Join(dir, "jwks"+f.suffix+".json"))
			if err != nil {
				t.Fatalf("read jwks: %v", err)
			}
			var jwks jose.JSONWebKeySet
			if err := json.Unmarshal(jwksRaw, &jwks); err != nil {
				t.Fatalf("parse jwks: %v", err)
			}
			if len(jwks.Keys) != 1 {
				t.Fatalf("jwks has %d keys, want 1", len(jwks.Keys))
			}

			// The private key is written for anyone regenerating by hand; it
			// must at least be there and look like a PEM block.
			keyPEM, err := os.ReadFile(filepath.Join(dir, "signing_key"+f.suffix+".pem"))
			if err != nil {
				t.Fatalf("read signing key: %v", err)
			}
			if !strings.HasPrefix(string(keyPEM), "-----BEGIN EC PRIVATE KEY-----") {
				t.Error("signing key is not an EC private key PEM block")
			}

			sig, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.SignatureAlgorithm(f.alg)})
			if err != nil {
				t.Fatalf("parse token as %s: %v", f.alg, err)
			}
			if got := sig.Signatures[0].Header.Algorithm; got != f.alg {
				t.Errorf("token alg is %q, want %q", got, f.alg)
			}
			if got := sig.Signatures[0].Header.KeyID; got != f.keyID {
				t.Errorf("token kid is %q, want %q", got, f.keyID)
			}

			payload, err := sig.Verify(jwks.Keys[0])
			if err != nil {
				t.Fatalf("the token does not verify under the JWKS written beside it: %v", err)
			}

			var claims struct {
				Issuer   string `json:"iss"`
				Subject  string `json:"sub"`
				TenantID string `json:"tenant_id"`
			}
			if err := json.Unmarshal(payload, &claims); err != nil {
				t.Fatalf("parse claims: %v", err)
			}
			if claims.Issuer != "https://as.example.org" {
				t.Errorf("iss = %q", claims.Issuer)
			}
			if claims.Subject != "issuer-abc" {
				t.Errorf("sub = %q", claims.Subject)
			}
			if claims.TenantID != "shard-a" {
				t.Errorf("tenant_id = %q", claims.TenantID)
			}
		})
	}
}

// Each curve must get its own key and its own files; a copy-paste slip in the
// table would otherwise leave two "different" fixtures signed by one key.
func TestFixturesAreDistinct(t *testing.T) {
	seenSeed := map[string]string{}
	seenSuffix := map[string]string{}
	for _, f := range fixtures {
		if prev, ok := seenSeed[f.seed]; ok {
			t.Errorf("%s reuses %s's seed", f.alg, prev)
		}
		seenSeed[f.seed] = f.alg
		if prev, ok := seenSuffix[f.suffix]; ok {
			t.Errorf("%s reuses %s's filename suffix %q", f.alg, prev, f.suffix)
		}
		seenSuffix[f.suffix] = f.alg
	}
}

// The error paths matter as much as the happy one: a generator that fails
// silently, or half-writes a fixture set, would be worse than one that stops.
func TestWriteRefusesBadInput(t *testing.T) {
	good := fixtures[0]

	t.Run("seed that is not hex", func(t *testing.T) {
		bad := good
		bad.seed = "nothex"
		if err := write(t.TempDir(), bad); err == nil {
			t.Fatal("accepted a non-hex seed")
		}
	})

	t.Run("seed of the wrong width for the curve", func(t *testing.T) {
		bad := good
		bad.seed = "0102"
		if err := write(t.TempDir(), bad); err == nil {
			t.Fatal("accepted a 2-byte scalar for P-256")
		}
	})

	t.Run("output directory that cannot be written", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "does-not-exist")
		if err := write(dir, good); err == nil {
			t.Fatal("accepted a directory that does not exist")
		}
	})
}

func TestRunWritesEveryFixture(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested", "testdata")
	if err := run(dir, fixtures); err != nil {
		t.Fatalf("run: %v", err)
	}
	for _, f := range fixtures {
		for _, name := range []string{"token" + f.suffix + ".txt", "jwks" + f.suffix + ".json", "signing_key" + f.suffix + ".pem"} {
			if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
				t.Errorf("%s missing after run: %v", name, err)
			}
		}
	}
}

func TestRunReportsAnUnusableOutputDirectory(t *testing.T) {
	// A regular file where the directory should be: MkdirAll cannot turn
	// that into a directory, so run has to say so rather than press on and
	// fail once per fixture.
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
		t.Fatalf("setup: %v", err)
	}
	if err := run(filepath.Join(blocker, "testdata"), fixtures); err == nil {
		t.Fatal("run accepted an output path that cannot be created")
	}
}

// One bad fixture must stop the run. Pressing on would leave a directory
// where some files are current and others are stale - the worst outcome for
// a cross-language fixture set, because the mismatch shows up as a confusing
// test failure on the other side rather than as a generator error here.
func TestRunStopsAtTheFirstBadFixture(t *testing.T) {
	bad := fixtures[0]
	bad.seed = "nothex"
	dir := t.TempDir()
	if err := run(dir, []curveFixture{bad, fixtures[0]}); err == nil {
		t.Fatal("run continued past a fixture it could not write")
	}
	if entries, err := os.ReadDir(dir); err != nil {
		t.Fatalf("readdir: %v", err)
	} else if len(entries) != 0 {
		t.Errorf("run left %d files behind after failing", len(entries))
	}
}

// The AS signs with a fixed set of algorithms. A fixture on a curve outside
// it must be refused when the key manager is built, not silently skipped or
// written out unsigned.
func TestWriteRefusesACurveTheASCannotSignWith(t *testing.T) {
	bad := curveFixture{
		curve:  elliptic.P224(),
		seed:   "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c",
		keyID:  "p224",
		suffix: "_p224",
		alg:    "ES224",
	}
	if err := write(t.TempDir(), bad); err == nil {
		t.Fatal("accepted a P-224 key; the AS has no algorithm for it")
	}
}
