package ja4_test

import (
	"testing"

	"go.notyandex.cloud/japanser/ja4"
)

func TestParse(t *testing.T) {
	cases := []struct {
		input string
		want  ja4.JA4
		err   bool
	}{
		{
			input: "t13d1516h2_8daaf6152771_e5627efa2ab1",
			want: ja4.JA4{
				Protocol: "t", Version: "13", SNI: "d",
				NumCiphers: 15, NumExt: 16, ALPN: "h2",
				CipherHash: "8daaf6152771", ExtHash: "e5627efa2ab1",
			},
		},
		{
			input: "t13i020000_000000000000_000000000000",
			want: ja4.JA4{
				Protocol: "t", Version: "13", SNI: "i",
				NumCiphers: 2, NumExt: 0, ALPN: "00",
				CipherHash: "000000000000", ExtHash: "000000000000",
			},
		},
		{
			input: "q13d1012h2_abc123def456_123456abcdef",
			want: ja4.JA4{
				Protocol: "q", Version: "13", SNI: "d",
				NumCiphers: 10, NumExt: 12, ALPN: "h2",
				CipherHash: "abc123def456", ExtHash: "123456abcdef",
			},
		},
		{input: "t13d3012h2_1d37bd780c83_882d495ac381", err: false},
		{input: "invalid", err: true},
		{input: "x13d1516h2_8daaf6152771_e5627efa2ab1", err: true},
		{input: "t99d1516h2_8daaf6152771_e5627efa2ab1", err: true},
		{input: "t13x1516h2_8daaf6152771_e5627efa2ab1", err: true},
		{input: "t13d1516h2_short_e5627efa2ab1", err: true},
	}

	for _, c := range cases {
		got, err := ja4.Parse(c.input)
		if c.err {
			if err == nil {
				t.Errorf("Parse(%q): expected error, got nil", c.input)
			}
			continue
		}
		if err != nil {
			t.Errorf("Parse(%q): unexpected error: %v", c.input, err)
			continue
		}
		if c.want.Protocol != "" {
			if got.Protocol != c.want.Protocol || got.Version != c.want.Version ||
				got.SNI != c.want.SNI || got.NumCiphers != c.want.NumCiphers ||
				got.NumExt != c.want.NumExt || got.ALPN != c.want.ALPN ||
				got.CipherHash != c.want.CipherHash || got.ExtHash != c.want.ExtHash {
				t.Errorf("Parse(%q) = %+v, want %+v", c.input, got, c.want)
			}
		}
	}
}

func TestRoundtrip(t *testing.T) {
	inputs := []string{
		"t13d1516h2_8daaf6152771_e5627efa2ab1",
		"t13i020000_000000000000_000000000000",
		"q13d1012h2_abc123def456_123456abcdef",
		"t13d3012h2_1d37bd780c83_882d495ac381",
	}
	for _, s := range inputs {
		got, err := ja4.Parse(s)
		if err != nil {
			t.Fatalf("Parse(%q): %v", s, err)
		}
		if got.String() != s {
			t.Errorf("roundtrip(%q): got %q", s, got.String())
		}
	}
}
