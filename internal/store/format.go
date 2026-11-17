package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ricwo/sec/internal/ids"
)

// A version file is three plaintext lines followed by an armored age payload:
//
//	sec v1
//	{"id":"…","name":"OPENAI_API_KEY","parents":["…"],"time":"…","host":"…","op":"set","body":"…"}
//	mac <base64 HMAC-SHA256 of the header line>
//	-----BEGIN AGE ENCRYPTED FILE-----
//	…
//
// The header is readable without the store key, so sync, conflict detection and
// history work while sec is locked. It holds no values: status, notes and the value
// live in the encrypted body. The mac and the body tag are keyed with a key derived
// from the store identity, so a file can only be written by someone who has unlocked
// the store, even though anyone with the public recipient could encrypt to it.
const magic = "sec v1"

// Ops a version can carry.
const (
	OpSet    = "set"
	OpDelete = "delete"
)

// Header is the plaintext part of a version.
type Header struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Parents []string  `json:"parents"`
	Time    time.Time `json:"time"`
	Host    string    `json:"host"`
	By      string    `json:"by,omitempty"`
	Op      string    `json:"op"`
	// Body is a keyed tag over the name and the encrypted body. Two versions of a
	// name with the same tag hold the same value and metadata.
	Body string `json:"body"`
	// Payload is the SHA-256 of the encrypted payload as stored, so a damaged
	// copy is recognised (and replaced by sync) without the store key.
	Payload string `json:"payload"`
}

// Body is the encrypted part of a version.
type Body struct {
	Value   string `json:"value,omitempty"`
	Status  string `json:"status,omitempty"`
	Note    string `json:"note,omitempty"`
	Section string `json:"section,omitempty"`
	// Pad rounds the encrypted body up to a multiple of padTo bytes, so the
	// file size does not give away the length of the value. Cleared on read.
	Pad string `json:"pad,omitempty"`
}

const padTo = 256

// MaxValueSize bounds a value, so every version file stays far below
// MaxFileSize after encryption and armor.
const MaxValueSize = 256 << 10

var (
	nameRE  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	idRE    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	labelRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
)

// ValidName reports whether s can name a secret: an environment variable name.
func ValidName(s string) bool { return nameRE.MatchString(s) }

// ValidID reports whether s is a version id (a lowercase UUIDv7).
func ValidID(s string) bool { return idRE.MatchString(s) }

// ValidLabel reports whether s can label an unlock method.
func ValidLabel(s string) bool { return labelRE.MatchString(s) }

// NewID returns a UUIDv7: time-ordered, so ids sort roughly by creation time.
func NewID() string { return ids.New() }

// rawVersion is a version file split into its parts, before any crypto.
type rawVersion struct {
	Header     Header
	HeaderLine []byte
	MAC        []byte
	Payload    []byte // armored age file
}

func encodeVersion(headerLine, mac, payload []byte) []byte {
	var b bytes.Buffer
	b.WriteString(magic + "\n")
	b.Write(headerLine)
	b.WriteString("\nmac " + base64.RawStdEncoding.EncodeToString(mac) + "\n")
	b.Write(payload)
	return b.Bytes()
}

func parseVersion(data []byte) (*rawVersion, error) {
	parts := bytes.SplitN(data, []byte("\n"), 4)
	if len(parts) != 4 || string(parts[0]) != magic {
		return nil, errors.New("not a sec version file")
	}
	var h Header
	dec := json.NewDecoder(bytes.NewReader(parts[1]))
	if err := dec.Decode(&h); err != nil {
		return nil, fmt.Errorf("bad header: %w", err)
	}
	macLine, ok := strings.CutPrefix(string(parts[2]), "mac ")
	if !ok {
		return nil, errors.New("missing mac line")
	}
	mac, err := base64.RawStdEncoding.DecodeString(macLine)
	if err != nil {
		return nil, fmt.Errorf("bad mac: %w", err)
	}
	if !ValidName(h.Name) || !ValidID(h.ID) {
		return nil, errors.New("bad name or id in header")
	}
	if h.Op != OpSet && h.Op != OpDelete {
		return nil, fmt.Errorf("unknown op %q", h.Op)
	}
	seen := map[string]bool{}
	for _, p := range h.Parents {
		if !ValidID(p) || p == h.ID || seen[p] {
			return nil, errors.New("bad parent id in header")
		}
		seen[p] = true
	}
	if !printable(h.Host) || !printable(h.By) {
		return nil, errors.New("host or author is not printable text")
	}
	if sum := sha256.Sum256(parts[3]); h.Payload != hex.EncodeToString(sum[:]) {
		return nil, errors.New("payload damaged (it does not match its header)")
	}
	return &rawVersion{Header: h, HeaderLine: parts[1], MAC: mac, Payload: parts[3]}, nil
}

// printable accepts short, single-line text without control characters, so
// header fields can be shown in a terminal or a transcript as they are.
func printable(s string) bool {
	if len(s) > 128 || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' || unicode.Is(unicode.Bidi_Control, r) {
			return false
		}
	}
	return true
}
