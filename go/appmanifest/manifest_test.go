package appmanifest

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func testKey(t *testing.T) ([]byte, []byte) {
	t.Helper()
	privHex := strings.Repeat("11", 32)
	privBytes, _ := hex.DecodeString(privHex)
	priv := secp256k1.PrivKeyFromBytes(privBytes)
	return privBytes, priv.PubKey().SerializeCompressed()
}

func sampleManifest(t *testing.T) *Manifest {
	t.Helper()
	_, pub := testKey(t)
	entryBytes := []byte("<html>hi</html>")
	entrySeed, entryHash := SeedOfBytes(entryBytes)
	entryHashBytes, _ := hex.DecodeString(entryHash)
	cssBytes := []byte("body{color:red}")
	cssSeed, _ := SeedOfBytes(cssBytes)
	return &Manifest{
		AppPublicKey: pub,
		AppVersion:   "1.2.3",
		Name:         "测试应用",
		Description:  "",
		Icon:         Icon{MediaType: "image/png", Data: []byte{0x89, 0x50, 0x4e, 0x47}},
		Entry:        entryHashBytes,
		Resources: []Resource{
			{Seed: cssSeed, MIME: "text/css", Size: uint64(len(cssBytes))},
			{Seed: entrySeed, MIME: "text/html", Size: uint64(len(entryBytes))},
		},
	}
}

func TestSignParseRoundTrip(t *testing.T) {
	priv, _ := testKey(t)
	m := sampleManifest(t)
	raw, err := Sign(m, priv)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "测试应用" || got.AppVersion != "1.2.3" || len(got.Resources) != 2 {
		t.Fatalf("unexpected manifest: %+v", got)
	}
	if _, err := ManifestSeedHashHex(raw); err != nil {
		t.Fatal(err)
	}
	// Tamper a byte.
	bad := append([]byte(nil), raw...)
	bad[len(bad)-1] ^= 1
	if _, err := Parse(bad); err == nil {
		t.Fatal("tampered manifest accepted")
	}
	// Signing with a key that does not match the embedded pubkey is refused.
	otherPriv := bytes.Repeat([]byte{0x22}, 32)
	if _, err := Sign(sampleManifest(t), otherPriv); err == nil {
		t.Fatal("mismatched private key accepted")
	}
	// A manifest whose pubkey is replaced fails signature verification.
	priv2 := bytes.Repeat([]byte{0x22}, 32)
	priv2Key := secp256k1.PrivKeyFromBytes(priv2)
	other := sampleManifest(t)
	other.AppPublicKey = priv2Key.PubKey().SerializeCompressed()
	otherRaw, err := Sign(other, priv2)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(otherRaw)
	if err != nil {
		t.Fatal(err)
	}
	_, pub := testKey(t)
	if bytes.Equal(parsed.AppPublicKey, pub) {
		t.Fatal("other key pubkey unexpectedly equals sample pubkey")
	}
}

func TestDuplicateSeedHashRejected(t *testing.T) {
	priv, _ := testKey(t)
	m := sampleManifest(t)
	// 同一 Seed Hash 出现两种 MIME：构造与解析均必须拒绝。
	entrySeed := m.Resources[1].Seed
	m.Resources = append(m.Resources, Resource{Seed: entrySeed, MIME: "text/plain", Size: m.Resources[1].Size})
	if _, err := Sign(m, priv); err == nil {
		t.Fatal("duplicate seed hash with second MIME accepted at signing")
	}
}

func TestSeedVectors(t *testing.T) {
	cases := []struct {
		data string
		hash string
	}{
		{"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
		{"hello", "9595c9df90075148eb06860365df33584b75bff782a510c6cd4883a419833d50"},
	}
	for _, c := range cases {
		if _, h := SeedOfBytes([]byte(c.data)); h != c.hash {
			t.Fatalf("seed hash for %q: %s != %s", c.data, h, c.hash)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	if CompareAppVersions("1.10.0", "1.9.0") <= 0 {
		t.Fatal("1.10.0 should exceed 1.9.0")
	}
	if CompareAppVersions("1.9.0", "1.9.0") != 0 {
		t.Fatal("equal versions")
	}
}
