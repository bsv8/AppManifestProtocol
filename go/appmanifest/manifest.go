// Package appmanifest implements the AppManifestProtocol application
// manifest (应用单): a publisher-signed deterministic-CBOR document that
// binds an app public key, display data, the entry file and every bundled
// resource by MasterSeed seed.
//
// Wire format (v1, frozen):
//   - Deterministic CBOR map (RFC 8949 core deterministic encoding),
//     text keys: schema, version, appPublicKey, appVersion, name,
//     description, icon, entry, resources, signature.
//   - signature is 64-byte compact secp256k1 (low-S) over
//     SHA256(UTF8("bsv8.app-manifest.v1") || 0x00 || unsignedCBOR),
//     where unsignedCBOR is the same map without the signature key.
//   - entry is the 32-byte Seed Hash of the entry file.
//   - resources[] items are {seed, mime, size}; seed is the raw MasterSeed
//     bytes, sorted by Seed Hash ascending then MIME UTF-8 bytes ascending.
//   - The manifest Seed Hash is SHA256 over the final signed CBOR bytes.
package appmanifest

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	masterseed "github.com/bsv8/MasterSeed"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/fxamacker/cbor/v2"
)

const (
	Schema      = "bsv8.app-manifest"
	Version     = 1
	SignDomain  = "bsv8.app-manifest.v1"
	MaxIconBytes = 256 * 1024
	MaxResources = 100000
	MaxSize     = (1 << 53) - 1
)

var (
	ErrInvalid       = errors.New("appmanifest: invalid")
	ErrBadSignature  = errors.New("appmanifest: bad signature")
)

type Icon struct {
	MediaType string
	Data      []byte
}

type Resource struct {
	Seed []byte // raw MasterSeed bytes
	MIME string
	Size uint64 // final file size in bytes
}

func (r Resource) SeedHash() []byte {
	h := sha256.Sum256(r.Seed)
	return h[:]
}
func (r Resource) SeedHashHex() string { return fmt.Sprintf("%x", r.SeedHash()) }

type Manifest struct {
	AppPublicKey []byte // 33-byte compressed
	AppVersion   string
	Name         string
	Description  string
	Icon         Icon
	Entry        []byte // 32-byte Seed Hash
	Resources    []Resource
	Signature    []byte // 64-byte compact
}

var encMode cbor.EncMode
var decMode cbor.DecMode

func init() {
	var err error
	encMode, err = cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		panic(err)
	}
	decMode, err = cbor.DecOptions{
		MaxArrayElements: 100000,
		MaxMapPairs:      16,
		IntDec:           cbor.IntDecConvertNone,
	}.DecMode()
	if err != nil {
		panic(err)
	}
}

// SeedOfBytes computes the MasterSeed seed bytes and Seed Hash hex for data.
func SeedOfBytes(data []byte) (seed []byte, seedHashHex string) {
	seed = make([]byte, 0, ((len(data)+masterseed.BlockSize-1)/masterseed.BlockSize)*32)
	for off := 0; off < len(data); off += masterseed.BlockSize {
		end := off + masterseed.BlockSize
		if end > len(data) {
			end = len(data)
		}
		h := sha256.Sum256(data[off:end])
		seed = append(seed, h[:]...)
	}
	h := sha256.Sum256(seed)
	return seed, fmt.Sprintf("%x", h)
}

// SeedHashOfBytes returns the Seed Hash hex of a file's bytes.
func SeedHashOfBytes(data []byte) string {
	_, h := SeedOfBytes(data)
	return h
}

// ManifestSeedHashHex returns the MasterSeed Seed Hash hex of the final
// signed CBOR bytes.
func ManifestSeedHashHex(raw []byte) (string, error) {
	if _, err := Parse(raw); err != nil {
		return "", err
	}
	_, h := SeedOfBytes(raw)
	return h, nil
}

func signDigest(unsigned []byte) []byte {
	h := sha256.New()
	h.Write([]byte(SignDomain))
	h.Write([]byte{0})
	h.Write(unsigned)
	return h.Sum(nil)
}

func unsignedMap(m *Manifest) map[string]any {
	res := make([]any, len(m.Resources))
	for i, r := range m.Resources {
		res[i] = map[string]any{"mime": r.MIME, "seed": r.Seed, "size": r.Size}
	}
	iconData := m.Icon.Data
	if iconData == nil {
		iconData = []byte{}
	}
	return map[string]any{
		"schema":       Schema,
		"version":      uint64(Version),
		"appPublicKey": m.AppPublicKey,
		"appVersion":   m.AppVersion,
		"name":         m.Name,
		"description":  m.Description,
		"icon":         map[string]any{"data": iconData, "mediaType": m.Icon.MediaType},
		"entry":        m.Entry,
		"resources":    res,
	}
}

func encodeUnsigned(m *Manifest) ([]byte, error) {
	// Validate + normalize resource order before encoding.
	if err := validateFields(m); err != nil {
		return nil, err
	}
	sorted := append([]Resource(nil), m.Resources...)
	sort.SliceStable(sorted, func(i, j int) bool {
		c := bytes.Compare(sorted[i].SeedHash(), sorted[j].SeedHash())
		if c != 0 {
			return c < 0
		}
		return sorted[i].MIME < sorted[j].MIME
	})
	m.Resources = sorted
	return encMode.Marshal(unsignedMap(m))
}

// Sign validates m, orders resources, signs and returns the final CBOR bytes.
func Sign(m *Manifest, privKey []byte) ([]byte, error) {
	if len(privKey) != 32 {
		return nil, fmt.Errorf("%w: private key length", ErrInvalid)
	}
	priv := secp256k1.PrivKeyFromBytes(privKey)
	if priv == nil {
		return nil, fmt.Errorf("%w: private key out of range", ErrInvalid)
	}
	if !bytes.Equal(priv.PubKey().SerializeCompressed(), m.AppPublicKey) {
		return nil, fmt.Errorf("%w: private key does not match appPublicKey", ErrInvalid)
	}
	unsigned, err := encodeUnsigned(m)
	if err != nil {
		return nil, err
	}
	sig := ecdsa.Sign(priv, signDigest(unsigned))
	rScalar := sig.R()
	sScalar := sig.S()
	rb := rScalar.Bytes()
	sb := sScalar.Bytes()
	padded := make([]byte, 64)
	copy(padded[:32], rb[:])
	copy(padded[32:], sb[:])
	m.Signature = padded
	// Re-encode with signature.
	full := unsignedMap(m)
	full["signature"] = padded
	out, err := encMode.Marshal(full)
	if err != nil {
		return nil, err
	}
	// Ensure round-trip.
	if _, err := Parse(out); err != nil {
		return nil, err
	}
	return out, nil
}

func validateText(value string, maxCP int, allowEmpty bool) error {
	if !allowEmpty && value == "" {
		return fmt.Errorf("%w: empty text", ErrInvalid)
	}
	if strings.TrimSpace(value) != value {
		return fmt.Errorf("%w: untrimmed text", ErrInvalid)
	}
	for _, r := range value {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			return fmt.Errorf("%w: control character", ErrInvalid)
		}
	}
	if utf8.RuneCountInString(value) > maxCP {
		return fmt.Errorf("%w: text too long", ErrInvalid)
	}
	return nil
}

func pubKeyValid(b []byte) error {
	if len(b) != 33 || (b[0] != 0x02 && b[0] != 0x03) {
		return fmt.Errorf("%w: appPublicKey", ErrInvalid)
	}
	if _, err := secp256k1.ParsePubKey(b); err != nil {
		return fmt.Errorf("%w: appPublicKey not on curve", ErrInvalid)
	}
	return nil
}

func ValidateAppVersion(v string) error {
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return fmt.Errorf("%w: appVersion", ErrInvalid)
	}
	for _, p := range parts {
		if p == "" || len(p) > 18 {
			return fmt.Errorf("%w: appVersion", ErrInvalid)
		}
		if len(p) > 1 && p[0] == '0' {
			return fmt.Errorf("%w: appVersion leading zero", ErrInvalid)
		}
		for _, r := range p {
			if r < '0' || r > '9' {
				return fmt.Errorf("%w: appVersion", ErrInvalid)
			}
		}
	}
	return nil
}

// CompareAppVersions compares two valid versions segment-wise numerically.
func CompareAppVersions(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < 3; i++ {
		x, y := pa[i], pb[i]
		// No leading zeros (validated): longer length wins, else lexicographic.
		if len(x) != len(y) {
			if len(x) < len(y) {
				return -1
			}
			return 1
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

func validateFields(m *Manifest) error {
	if err := pubKeyValid(m.AppPublicKey); err != nil {
		return err
	}
	if err := ValidateAppVersion(m.AppVersion); err != nil {
		return err
	}
	if err := validateText(m.Name, 120, false); err != nil {
		return fmt.Errorf("%w: name", ErrInvalid)
	}
	if err := validateText(m.Description, 2000, true); err != nil {
		return fmt.Errorf("%w: description", ErrInvalid)
	}
	switch m.Icon.MediaType {
	case "image/png", "image/jpeg", "image/webp":
	default:
		return fmt.Errorf("%w: icon mediaType", ErrInvalid)
	}
	if len(m.Icon.Data) == 0 || len(m.Icon.Data) > MaxIconBytes {
		return fmt.Errorf("%w: icon data size", ErrInvalid)
	}
	if len(m.Entry) != 32 {
		return fmt.Errorf("%w: entry length", ErrInvalid)
	}
	if len(m.Resources) == 0 || len(m.Resources) > MaxResources {
		return fmt.Errorf("%w: resources count", ErrInvalid)
	}
	type key struct{ hash, mime string }
	seen := map[key]bool{}
	byHash := map[string]Resource{}
	entryHTML := false
	for _, r := range m.Resources {
		if len(r.Seed)%32 != 0 {
			return fmt.Errorf("%w: seed length", ErrInvalid)
		}
		if r.Size > MaxSize {
			return fmt.Errorf("%w: resource size", ErrInvalid)
		}
		if r.MIME == "" || len(r.MIME) > 256 {
			return fmt.Errorf("%w: mime", ErrInvalid)
		}
		for _, c := range r.MIME {
			if c < 0x21 || c > 0x7e {
				return fmt.Errorf("%w: mime charset", ErrInvalid)
			}
		}
		h := r.SeedHashHex()
		k := key{h, r.MIME}
		if seen[k] {
			return fmt.Errorf("%w: duplicate resource hash+mime", ErrInvalid)
		}
		seen[k] = true
		if prev, ok := byHash[h]; ok {
			if !bytes.Equal(prev.Seed, r.Seed) || prev.Size != r.Size {
				return fmt.Errorf("%w: same hash different seed/size", ErrInvalid)
			}
		} else {
			byHash[h] = r
		}
		if bytes.Equal(r.SeedHash(), m.Entry) && r.MIME == "text/html" {
			entryHTML = true
		}
	}
	if !entryHTML {
		return fmt.Errorf("%w: entry missing text/html resource", ErrInvalid)
	}
	return nil
}

func anyMap(v any) (map[string]any, bool) {
	switch t := v.(type) {
	case map[string]any:
		return t, true
	case map[any]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			ks, ok := k.(string)
			if !ok {
				return nil, false
			}
			out[ks] = val
		}
		return out, true
	}
	return nil, false
}

// Parse strictly decodes and verifies a manifest. It rejects non-canonical
// CBOR, duplicate/unknown/missing fields, invalid values, wrong resource
// order, and bad signatures.
func Parse(raw []byte) (*Manifest, error) {
	var top map[string]any
	if err := decMode.Unmarshal(raw, &top); err != nil {
		return nil, fmt.Errorf("%w: cbor: %v", ErrInvalid, err)
	}
	// Exact field set.
	want := []string{"schema", "version", "appPublicKey", "appVersion", "name", "description", "icon", "entry", "resources", "signature"}
	if len(top) != len(want) {
		return nil, fmt.Errorf("%w: field set", ErrInvalid)
	}
	for _, k := range want {
		if _, ok := top[k]; !ok {
			return nil, fmt.Errorf("%w: missing %s", ErrInvalid, k)
		}
	}
	str := func(k string) (string, error) {
		s, ok := top[k].(string)
		if !ok {
			return "", fmt.Errorf("%w: %s not text", ErrInvalid, k)
		}
		return s, nil
	}
	byt := func(k string) ([]byte, error) {
		b, ok := top[k].([]byte)
		if !ok {
			return nil, fmt.Errorf("%w: %s not bytes", ErrInvalid, k)
		}
		return b, nil
	}
	schema, err := str("schema")
	if err != nil || schema != Schema {
		return nil, fmt.Errorf("%w: schema", ErrInvalid)
	}
	ver, ok := top["version"].(uint64)
	if !ok || ver != Version {
		return nil, fmt.Errorf("%w: version", ErrInvalid)
	}
	pub, err := byt("appPublicKey")
	if err != nil {
		return nil, err
	}
	appVersion, err := str("appVersion")
	if err != nil {
		return nil, err
	}
	name, err := str("name")
	if err != nil {
		return nil, err
	}
	desc, err := str("description")
	if err != nil {
		return nil, err
	}
	iconMap, ok := anyMap(top["icon"])
	if !ok || len(iconMap) != 2 {
		return nil, fmt.Errorf("%w: icon", ErrInvalid)
	}
	iconData, ok1 := iconMap["data"].([]byte)
	iconMedia, ok2 := iconMap["mediaType"].(string)
	if !ok1 || !ok2 {
		return nil, fmt.Errorf("%w: icon fields", ErrInvalid)
	}
	entry, err := byt("entry")
	if err != nil {
		return nil, err
	}
	resRaw, ok := top["resources"].([]any)
	if !ok {
		return nil, fmt.Errorf("%w: resources", ErrInvalid)
	}
	resources := make([]Resource, 0, len(resRaw))
	for _, item := range resRaw {
		rm, ok := anyMap(item)
		if !ok || len(rm) != 3 {
			return nil, fmt.Errorf("%w: resource fields", ErrInvalid)
		}
		seed, ok1 := rm["seed"].([]byte)
		mime, ok2 := rm["mime"].(string)
		size, ok3 := rm["size"].(uint64)
		if !ok1 || !ok2 || !ok3 {
			return nil, fmt.Errorf("%w: resource types", ErrInvalid)
		}
		resources = append(resources, Resource{Seed: seed, MIME: mime, Size: size})
	}
	sig, err := byt("signature")
	if err != nil {
		return nil, err
	}
	if len(sig) != 64 {
		return nil, fmt.Errorf("%w: signature length", ErrInvalid)
	}
	m := &Manifest{
		AppPublicKey: pub, AppVersion: appVersion, Name: name, Description: desc,
		Icon: Icon{MediaType: iconMedia, Data: iconData}, Entry: entry,
		Resources: resources, Signature: sig,
	}
	if err := validateFields(m); err != nil {
		return nil, err
	}
	// Resource order must already be canonical.
	for i := 1; i < len(resources); i++ {
		c := bytes.Compare(resources[i-1].SeedHash(), resources[i].SeedHash())
		if c > 0 || (c == 0 && resources[i-1].MIME >= resources[i].MIME) {
			return nil, fmt.Errorf("%w: resources order", ErrInvalid)
		}
	}
	// Canonical re-encode must equal input (rejects non-canonical forms the
	// decoder accepts, duplicate keys are already rejected by decMode).
	unsigned, err := encMode.Marshal(unsignedMap(m))
	if err != nil {
		return nil, err
	}
	fullMap := unsignedMap(m)
	fullMap["signature"] = sig
	full, err := encMode.Marshal(fullMap)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(full, raw) {
		return nil, fmt.Errorf("%w: non-canonical encoding", ErrInvalid)
	}
	// Signature verification (compact, low-S).
	pubKey, err := secp256k1.ParsePubKey(pub)
	if err != nil {
		return nil, fmt.Errorf("%w: pubkey", ErrInvalid)
	}
	var r, s secp256k1.ModNScalar
	if r.SetByteSlice(sig[:32]) || s.SetByteSlice(sig[32:]) {
		return nil, fmt.Errorf("%w: signature scalars", ErrBadSignature)
	}
	if r.IsZero() || s.IsZero() || s.IsOverHalfOrder() {
		return nil, fmt.Errorf("%w: signature not low-S", ErrBadSignature)
	}
	signature := ecdsa.NewSignature(&r, &s)
	if !signature.Verify(signDigest(unsigned), pubKey) {
		return nil, fmt.Errorf("%w: verification failed", ErrBadSignature)
	}
	return m, nil
}

// BySeedHash returns the resource(s) for a Seed Hash (32-byte or hex form
// accepted via seedHashBytes) and the unique seed bytes entry.
func (m *Manifest) BySeedHash(seedHash []byte) ([]Resource, bool) {
	var out []Resource
	for _, r := range m.Resources {
		if bytes.Equal(r.SeedHash(), seedHash) {
			out = append(out, r)
		}
	}
	return out, len(out) > 0
}

// EntryResource returns the entry's text/html resource.
func (m *Manifest) EntryResource() (Resource, bool) {
	for _, r := range m.Resources {
		if bytes.Equal(r.SeedHash(), m.Entry) && r.MIME == "text/html" {
			return r, true
		}
	}
	return Resource{}, false
}

// VerifyFile checks data against a resource: size then full Seed Hash.
func (r Resource) VerifyFile(data []byte) error {
	if uint64(len(data)) != r.Size {
		return fmt.Errorf("%w: size mismatch", ErrInvalid)
	}
	seed, h := SeedOfBytes(data)
	if h != r.SeedHashHex() || !bytes.Equal(seed, r.Seed) {
		return fmt.Errorf("%w: seed hash mismatch", ErrInvalid)
	}
	return nil
}
