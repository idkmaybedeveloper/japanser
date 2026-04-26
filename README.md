# japanser

tiny go lib for parsing
[JA4](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md) TLS
fingerprint strings

## usage

```go
fp, err := ja4.Parse("t13d1516h2_8daaf6152771_e5627efa2ab1")
if err != nil {
    panic(err)
}

fmt.Println(fp.Protocol)   // t
fmt.Println(fp.Version)    // 13
fmt.Println(fp.SNI)        // d
fmt.Println(fp.NumCiphers) // 15
fmt.Println(fp.NumExt)     // 16
fmt.Println(fp.ALPN)       // h2
fmt.Println(fp.CipherHash) // 8daaf6152771
fmt.Println(fp.ExtHash)    // e5627efa2ab1

fmt.Println(fp.String())   // t13d1516h2_8daaf6152771_e5627efa2ab1
```

## format

`[proto:1][version:2][sni:1][ciphers:2][ext:2][alpn:2]_[cipher_hash:12]_[ext_hash:12]`

- **proto**: `t` (TCP), `q` (QUIC), `d` (DTLS)
- **version**: `13`, `12`, `11`, `10`, `s3`, `s2`, `d1`-`d3`, `00`
- **sni**: `d` if SNI present, `i` if absent
- **ciphers/ext**: zero-padded count, max `99`, GREASE excluded
- **alpn**: first+last char of first ALPN value, `00` if absent
- **hashes**: 12-char truncated sha256

## run tests

```bash
go test ./...
```

## ref

- [JA4.md](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md)
- [foxio blogpost](https://blog.foxio.io/ja4+-network-fingerprinting)
