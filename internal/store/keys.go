package store

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"filippo.io/age"
	"filippo.io/age/armor"
)

// Keys is an unlocked store: the store identity and the keys derived from it.
type Keys struct {
	identity  age.Identity
	recipient age.Recipient
	mac       []byte // authenticates version headers and bodies
	fp        []byte // fingerprints values for the audit log
}

// GenerateIdentity creates a new store identity, a hybrid post-quantum age key.
// It returns the identity and its recipient as strings.
func GenerateIdentity() (identity, recipient string, err error) {
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		return "", "", err
	}
	return id.String(), id.Recipient().String(), nil
}

// NewKeys checks that identity belongs to the store described by meta and derives
// the store's keys from it.
func NewKeys(meta *Meta, identity string) (*Keys, error) {
	identity = strings.TrimSpace(identity)
	var (
		id  age.Identity
		rcp string
	)
	switch {
	case strings.HasPrefix(identity, "AGE-SECRET-KEY-PQ-"):
		h, err := age.ParseHybridIdentity(identity)
		if err != nil {
			return nil, err
		}
		id, rcp = h, h.Recipient().String()
	case strings.HasPrefix(identity, "AGE-SECRET-KEY-"):
		x, err := age.ParseX25519Identity(identity)
		if err != nil {
			return nil, err
		}
		id, rcp = x, x.Recipient().String()
	default:
		return nil, errors.New("not an age identity")
	}
	if rcp != meta.Recipient {
		return nil, errors.New("this key belongs to a different store")
	}
	r, err := parseRecipient(meta.Recipient)
	if err != nil {
		return nil, err
	}
	derive := func(info string) []byte {
		k, err := hkdf.Key(sha256.New, []byte(identity), []byte(meta.ID), info, 32)
		if err != nil {
			panic(err)
		}
		return k
	}
	return &Keys{identity: id, recipient: r, mac: derive("sec/v1 mac"), fp: derive("sec/v1 fingerprint")}, nil
}

func parseRecipient(s string) (age.Recipient, error) {
	rs, err := age.ParseRecipients(strings.NewReader(s))
	if err != nil {
		return nil, err
	}
	if len(rs) != 1 {
		return nil, errors.New("store recipient must be a single age recipient")
	}
	return rs[0], nil
}

// Fingerprint returns a keyed fingerprint of a value. It identifies a value in the
// audit log and in history without revealing it, and cannot be checked against a
// guess without the store key.
func (k *Keys) Fingerprint(value string) string {
	m := hmac.New(sha256.New, k.fp)
	m.Write([]byte(value))
	return hex.EncodeToString(m.Sum(nil))
}

func (k *Keys) headerMAC(line []byte) []byte {
	m := hmac.New(sha256.New, k.mac)
	m.Write([]byte("sec v1 header\x00"))
	m.Write(line)
	return m.Sum(nil)
}

func (k *Keys) bodyTag(name string, body []byte) string {
	m := hmac.New(sha256.New, k.mac)
	m.Write([]byte("sec v1 body\x00" + name + "\x00"))
	m.Write(body)
	return base64.RawStdEncoding.EncodeToString(m.Sum(nil))
}

// RevocationMarker is the content of a revocation marker for the unlock file
// with this label and content. Binding the file's hash means a marker cannot be
// replayed against a later file that reuses the label.
func (k *Keys) RevocationMarker(label string, file []byte) []byte {
	sum := sha256.Sum256(file)
	m := hmac.New(sha256.New, k.mac)
	m.Write([]byte("sec v1 revoke\x00" + label + "\x00"))
	m.Write(sum[:])
	return []byte("sec revoke v1\n" + hex.EncodeToString(sum[:]) + "\n" + base64.RawStdEncoding.EncodeToString(m.Sum(nil)) + "\n")
}

// VerifyRevocation reports whether marker was written with this store's key
// for exactly this unlock file.
func (k *Keys) VerifyRevocation(label string, file, marker []byte) bool {
	return k != nil && file != nil && hmac.Equal(marker, k.RevocationMarker(label, file))
}

// Seal encrypts body and returns a version file for h. It fills in h.Body.
func (k *Keys) Seal(h *Header, body Body) ([]byte, error) {
	if !ValidName(h.Name) || !ValidID(h.ID) {
		return nil, errors.New("bad name or id")
	}
	if !printable(h.Host) || !printable(h.By) {
		return nil, errors.New("host or author is not printable text")
	}
	if len(body.Value) > MaxValueSize {
		return nil, fmt.Errorf("the value is larger than %d bytes; sec stores keys and tokens, not files", MaxValueSize)
	}
	plain, err := padded(body)
	if err != nil {
		return nil, err
	}
	h.Body = k.bodyTag(h.Name, plain)
	if h.Parents == nil {
		h.Parents = []string{}
	}
	var payload bytes.Buffer
	aw := armor.NewWriter(&payload)
	w, err := age.Encrypt(aw, k.recipient)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(plain); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	if err := aw.Close(); err != nil {
		return nil, err
	}
	payload.WriteString("\n")
	sum := sha256.Sum256(payload.Bytes())
	h.Payload = hex.EncodeToString(sum[:])
	line, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	return encodeVersion(line, k.headerMAC(line), payload.Bytes()), nil
}

// padded encodes body, padded to a multiple of padTo bytes. The padding depends
// only on the content, so equal bodies still encode, and tag, identically.
func padded(body Body) ([]byte, error) {
	body.Pad = "."
	plain, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	if extra := (padTo - len(plain)%padTo) % padTo; extra > 0 {
		body.Pad = strings.Repeat(".", 1+extra)
		if plain, err = json.Marshal(body); err != nil {
			return nil, err
		}
	}
	return plain, nil
}

// Open verifies and decrypts a version file.
func (k *Keys) Open(data []byte) (*Header, *Body, error) {
	raw, err := parseVersion(data)
	if err != nil {
		return nil, nil, err
	}
	if !hmac.Equal(raw.MAC, k.headerMAC(raw.HeaderLine)) {
		return nil, nil, errors.New("header failed authentication (written without the store key, or altered)")
	}
	r, err := age.Decrypt(armor.NewReader(bytes.NewReader(raw.Payload)), k.identity)
	if err != nil {
		return nil, nil, fmt.Errorf("decrypt: %w", err)
	}
	plain, err := io.ReadAll(r)
	if err != nil {
		return nil, nil, fmt.Errorf("decrypt: %w", err)
	}
	if !hmac.Equal([]byte(k.bodyTag(raw.Header.Name, plain)), []byte(raw.Header.Body)) {
		return nil, nil, errors.New("body does not match its header")
	}
	var b Body
	if err := json.Unmarshal(plain, &b); err != nil {
		return nil, nil, fmt.Errorf("bad body: %w", err)
	}
	b.Pad = ""
	return &raw.Header, &b, nil
}

// WrapIdentity encrypts the store identity to an unlock recipient, producing the
// contents of an unlock file.
func WrapIdentity(identity string, recipients ...age.Recipient) ([]byte, error) {
	var out bytes.Buffer
	aw := armor.NewWriter(&out)
	w, err := age.Encrypt(aw, recipients...)
	if err != nil {
		return nil, err
	}
	if _, err := io.WriteString(w, strings.TrimSpace(identity)+"\n"); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	if err := aw.Close(); err != nil {
		return nil, err
	}
	out.WriteString("\n")
	return out.Bytes(), nil
}

// UnwrapIdentity decrypts an unlock file with the given identities.
func UnwrapIdentity(data []byte, ids ...age.Identity) (string, error) {
	r, err := age.Decrypt(armor.NewReader(bytes.NewReader(data)), ids...)
	if err != nil {
		return "", err
	}
	b, err := io.ReadAll(io.LimitReader(r, 64<<10))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// StanzaTypes lists the recipient types an unlock file was encrypted to, such as
// "scrypt", "X25519", "mlkem768x25519" or a plugin name, without decrypting it.
func StanzaTypes(data []byte) []string {
	hdr, err := age.ExtractHeader(armor.NewReader(bytes.NewReader(data)))
	if err != nil {
		return nil
	}
	var types []string
	for _, line := range strings.Split(string(hdr), "\n") {
		if rest, ok := strings.CutPrefix(line, "-> "); ok {
			if f := strings.Fields(rest); len(f) > 0 {
				types = append(types, f[0])
			}
		}
	}
	return types
}
