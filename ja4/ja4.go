package ja4

import (
	"fmt"
	"strconv"
	"strings"
)

type JA4 struct {
	Protocol   string // q, d, t
	Version    string // 13, 12, 11, 10, s3, s2, d1, d2, d3, 00
	SNI        string // d or i
	NumCiphers int    // 0-99
	NumExt     int    // 0-99
	ALPN       string // h2, h1, 00, etc.
	CipherHash string // 12-char truncated sha256
	ExtHash    string // 12-char truncated sha256
}

var validProtocols = map[byte]bool{'q': true, 'd': true, 't': true}
var validVersions = map[string]bool{
	"13": true, "12": true, "11": true, "10": true,
	"s3": true, "s2": true,
	"d1": true, "d2": true, "d3": true,
	"00": true,
}

func Parse(s string) (*JA4, error) {
	parts := strings.SplitN(s, "_", 3)
	if len(parts) != 3 {
		return nil, fmt.Errorf("ja4: expected 3 underscore-separ parts, got %d", len(parts))
	}

	head, cipherHash, extHash := parts[0], parts[1], parts[2]

	/* head format: [protocol:1][version:2][sni:1][ciphers:2][ext:2][alpn:2]
	/* minimum 10 chars, alpn may be longer only in edge cases but spec says 2 */
	if len(head) < 10 {
		return nil, fmt.Errorf("ja4: header too short: %q", head)
	}

	proto := head[0]
	if !validProtocols[proto] {
		return nil, fmt.Errorf("ja4: unknown protocol %q", proto)
	}

	version := head[1:3]
	if !validVersions[version] {
		return nil, fmt.Errorf("ja4: unknown version %q", version)
	}

	sni := head[3]
	if sni != 'd' && sni != 'i' {
		return nil, fmt.Errorf("ja4: unknown SNI indicator %q", sni)
	}

	numCiphers, err := strconv.Atoi(head[4:6])
	if err != nil {
		return nil, fmt.Errorf("ja4: invalid cipher count %q", head[4:6])
	}

	numExt, err := strconv.Atoi(head[6:8])
	if err != nil {
		return nil, fmt.Errorf("ja4: invalid extension count %q", head[6:8])
	}

	alpn := head[8:]
	if len(alpn) != 2 {
		return nil, fmt.Errorf("ja4: ALPN field MUST be 2 chars, got %q", alpn)
	}

	if len(cipherHash) != 12 {
		return nil, fmt.Errorf("ja4: cipher hash MUST be 12 chars, got %q", cipherHash)
	}
	if len(extHash) != 12 {
		return nil, fmt.Errorf("ja4: ext hash MUST be 12 chars, got %q", extHash)
	}

	return &JA4{
		Protocol:   string(proto),
		Version:    version,
		SNI:        string(sni),
		NumCiphers: numCiphers,
		NumExt:     numExt,
		ALPN:       alpn,
		CipherHash: cipherHash,
		ExtHash:    extHash,
	}, nil
}

/* string reconstructs the canonical ja4 string from the parsed struct. */
func (j *JA4) String() string {
	return fmt.Sprintf("%s%s%s%02d%02d%s_%s_%s", /* i died while writting dis */
		j.Protocol, j.Version, j.SNI,
		j.NumCiphers, j.NumExt, j.ALPN,
		j.CipherHash, j.ExtHash,
	)
}
