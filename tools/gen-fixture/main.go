// Command gen-fixture regenerates rust/token-format/testdata/{token,jwks}*
// — a real access token minted by internal/accesstoken.KeyManager (the exact
// code path cmd/as uses) plus its JWKS, so the Rust token-format crate's
// tests decode/verify a token that genuinely came out of this service's own
// issuance path, not a hand-crafted lookalike. Re-run this
// (`go run ./tools/gen-fixture`) whenever AccessTokenClaims' shape changes.
//
// One fixture per curve the AS can sign with: the Rust crate accepts ES256,
// ES384 and ES512, and a fixture for each is what keeps that claim honest
// rather than asserted. P-256 keeps the unsuffixed filenames it has always
// had.
//
// The signing key is fixed (not randomly generated) so the fixture is
// reproducible and diffs cleanly in git when regenerated.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"time"

	tokenauthclaims "github.com/sirosfoundation/go-tokenauth/claims"

	"github.com/sirosfoundation/siros-status-service/internal/accesstoken"
)

// Fixed test-only keys (never used for anything but these fixtures) so
// regenerating produces a byte-identical JWKS every time. The scalars are
// arbitrary but valid: each is the right width for its curve, and P-521's
// leading byte is zero because its order is just under 2^521.
type curveFixture struct {
	curve  elliptic.Curve
	seed   string // hex, exactly the curve's scalar width
	keyID  string
	suffix string // appended to each filename; empty for P-256
	alg    string // only for the log line
}

var fixtures = []curveFixture{
	{
		curve:  elliptic.P256(),
		seed:   "9c46e9ec5c9fbb9e6f74c8f2e4c0eefcdbb03c5b0d5fbf2b3e4b6c9e5f4d3c2b",
		keyID:  "test-key-1",
		suffix: "",
		alg:    "ES256",
	},
	{
		curve:  elliptic.P384(),
		seed:   "3a101b26313c47525d68737e89949faab5c0cbd6e1ecf7020d18232e39444f5a65707b86919ca7b2bdc8d3dee9f4ff0a",
		keyID:  "test-key-p384",
		suffix: "_p384",
		alg:    "ES384",
	},
	{
		curve:  elliptic.P521(),
		seed:   "00030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3",
		keyID:  "test-key-p521",
		suffix: "_p521",
		alg:    "ES512",
	},
}

func main() {
	// Errors travel back as values rather than ending the process where they
	// happen: an os.Exit buried in a helper cannot be exercised by a test, so
	// every one of these branches would be unreachable and unverified.
	if err := run(filepath.Join("rust", "token-format", "testdata"), fixtures); err != nil {
		fmt.Fprintln(os.Stderr, "gen-fixture:", err)
		os.Exit(1)
	}
}

// run takes the fixture list rather than reading the package-level one so a
// test can hand it a fixture that fails, and check that one bad curve stops
// the run instead of leaving a half-written set behind.
func run(outDir string, list []curveFixture) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", outDir, err)
	}
	for _, f := range list {
		if err := write(outDir, f); err != nil {
			return err
		}
	}
	return nil
}

func write(outDir string, f curveFixture) error {
	seed, err := hex.DecodeString(f.seed)
	if err != nil {
		return fmt.Errorf("bad hex constant for %s: %w", f.alg, err)
	}
	key, err := ecdsa.ParseRawPrivateKey(f.curve, seed)
	if err != nil {
		return fmt.Errorf("parse fixed %s key: %w", f.curve.Params().Name, err)
	}

	km, err := accesstoken.NewKeyManager(key, f.keyID)
	if err != nil {
		return err
	}

	now := time.Now()
	token, err := km.Issue(accesstoken.IssueParams{
		Issuer:   "https://as.example.org",
		Audience: "siros-status-service",
		Subject:  "issuer-abc",
		TenantID: "shard-a",
		TAC:      tokenauthclaims.TAC("iwr"),
		TTL:      time.Hour,
	})
	if err != nil {
		return fmt.Errorf("issue: %w", err)
	}

	jwks, err := json.MarshalIndent(km.JWKS(), "", "  ")
	if err != nil {
		return fmt.Errorf("marshal jwks: %w", err)
	}

	// Also dump the raw private key PEM, purely for anyone regenerating the
	// fixture by hand later or cross-checking with another tool - not
	// consumed by the Rust tests, which only ever see the public JWKS.
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return fmt.Errorf("marshal key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	for _, out := range []struct {
		name string
		data []byte
	}{
		{"token" + f.suffix + ".txt", []byte(token + "\n")},
		{"jwks" + f.suffix + ".json", append(jwks, '\n')},
		{"signing_key" + f.suffix + ".pem", keyPEM},
	} {
		path := filepath.Join(outDir, out.name)
		if err := os.WriteFile(path, out.data, 0o644); err != nil {
			return fmt.Errorf("write %s: %w", path, err)
		}
	}

	fmt.Printf("wrote %s fixture (%s) to %s (issued_at=%s, expires_at=%s)\n",
		f.curve.Params().Name, f.alg, outDir,
		now.Format(time.RFC3339), now.Add(time.Hour).Format(time.RFC3339))
	return nil
}
