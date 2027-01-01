# `dns_wire`

<!-- blood-libs:header:start -->
<p align="left"><a href="https://github.com/Blood-Libs/dns-wire/actions/workflows/ci.yml"><img src="https://github.com/Blood-Libs/dns-wire/actions/workflows/ci.yml/badge.svg" alt="CI"></a> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/blood-v0026.svg" alt="Blood v0.0.26"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/caps-empty.svg" alt="caps: []"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/unsafe-zero.svg" alt="0 unsafe"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/wasm-freestanding.svg" alt="wasm32 0 imports"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/license-apache2.svg" alt="Apache-2.0"> <a href="https://nerdofertas.com/"><img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/sponsor-nerd-ofertas.svg" alt="sponsor: Nerd Ofertas"></a></p>

> **Install (`Blood v0.0.26`):** `blood pkg add github:Blood-Libs/dns-wire@v0.1.0 --name dns_wire`
> **Docs & Benchmarks:** [blood-libs.github.io/dns-wire/](https://blood-libs.github.io/dns-wire/) · **Catalog:** [Blood-Libs Catalog](https://github.com/Blood-Libs/.github/blob/main/CATALOG.md) · **All 340 benchmarks:** [Blood-Libs/benchmarks](https://github.com/Blood-Libs/benchmarks) · **Category:** Web, HTTP & Wire Protocols

| Target | Blood `v0.0.26` | Rust `1.101` | Delta |
|---|---:|---:|---|
| Native x86_64 | 0.454 ms | 0.974 ms | **Blood 2.15× faster** |
| WASM32 `Oz` gz | 26.2 KiB | 112.3 KiB | -77% |
| Native ELF / RSS | 252.6 KiB / 1888 KiB | 626.5 KiB / 2216 KiB | -60% ELF |
| LLVM Tests | 18/18 passed (1.08s) | N/A | `0 failed` |
<!-- blood-libs:header:end -->

Pure, sans-I/O DNS wire-format codec, EDNS0, DNSSEC, SVCB/HTTPS, DoH/TCP framing, and RFC 1035 master zonefile parser & formatter written in **Blood `v0.0.26`**.

- **Absolute purity:** `caps: []`, `0 unsafe`, `0 extern service`, zero OS/network I/O (operates solely over `[u8]` and `str`), zero external dependencies (only `std`).
- **Cross-target:** works identically on native LLVM targets, the Blood BIR VM (`--engine vm`), and freestanding `wasm32-unknown-unknown`.
- **Zero-allocation fast-path:** `peek_header`, `validate_header`, and `encode_header_into` are proven under `@budget(max_heap_allocs: 0)`.
- **Anti-DoS hardened:** rejects forward pointers, out-of-bounds targets, self-loops, label-advance pointer cycles, hop chains `> 128`, reserved label type bits (`0x40`/`0x80`), labels `> 63` bytes, and names `> 255` bytes; uses `std.SecureMap` (SipHash-1-3) for RFC 1035 name compression.

## Installation

Add `dns_wire` to your `package.blood` manifest:

```blood
Package {
    name: "my_app"
    deps: [
        Dep {
            name: "dns_wire"
            source: .Git { url: "https://github.com/Blood-Libs/dns-wire.git", tag: "v0.1.0" }
            caps: []
        }
    ]
}
```

## Quick Start

### 1. Encode a DNS Query & DoH Parameter

```blood
namespace example

pub fn build_doh_query() -> str fails { dns_wire.DnsError } {
    let name: dns_wire.Name = dns_wire.Name.parse("www.example.com.")?
    let query: dns_wire.Message = dns_wire.Message.query(0u16, move name, .A)
    // RFC 8484 base64url without padding:
    // "AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB"
    dns_wire.encode_doh_query_param(query, true)?
}
```

### 2. Zero-Alloc Header Inspection & Full Message Decoding

```blood
namespace example

pub fn inspect_packet(packet: [u8]) -> dns_wire.Message fails { dns_wire.DnsError } {
    // 0 heap allocations on the header fast-path:
    let hdr: dns_wire.Header = dns_wire.peek_header(packet)?
    let _ = hdr.id
    dns_wire.decode_message(packet)?
}
```

### 3. Parse & Format an RFC 1035 Master Zonefile

```blood
namespace example

pub fn roundtrip_zone(text: str) -> str fails { dns_wire.DnsError } {
    let zone: dns_wire.Zone = dns_wire.parse_zone(text, .None)?
    dns_wire.format_zone(zone)
}
```

### 4. DNSSEC `key_tag` & RFC 9460 `HTTPS` Records

```blood
namespace example

pub fn check_dnskey_tag(dk: dns_wire.DnskeyData) -> u16 {
    // Exact RFC 4034 Appendix B (and Appendix B.1 algorithm 1) key tag:
    dk.key_tag()
}
```

## Module Layout

| File | Responsibility |
|---|---|
| `error.blood` | `DnsError` enum with byte/line diagnostics and `DnsError.format` |
| `ip.blood` | Pure `Ipv4Addr`, `Ipv6Addr` (RFC 5952 canonical formatting + IPv4-embedded parsing), `IpAddr` |
| `header.blood` | 12-byte `Header`, `MessageType`, `OpCode`, 12-bit `ResponseCode`, zero-alloc `peek_header` / `validate_header` / `encode_header_into` |
| `name.blood` | `Name` (RFC 4343 case-insensitive `Eq`/`Hash`/`SipHash`, RFC 4034 §6.1 canonical `Ord`), anti-DoS `decode_name_at`, `NameCompressor` (`std.SecureMap`) |
| `edns.blood` | RFC 6891 `Edns`, `EdnsCode`, `EdnsOption` (`ClientSubnet`, `Cookie`, `Nsid`, `Padding`, `ExtendedDnsError`, `Unknown`) |
| `rdata.blood` | `RecordClass`, `RecordType`, 23 typed `RData` variants + RFC 3597 `Unknown`, `DNSKEY` key_tag, `NSEC`/`NSEC3` Type Bit Maps, `SVCB`/`HTTPS` |
| `message.blood` | `Question`, `Record`, `Message` wire codec (with automatic OPT/extended-RCODE sync), RFC 1035 TCP framing, RFC 8484 DoH helpers |
| `zone.blood` | RFC 1035 §5 master zonefile lexer, parser (`$ORIGIN`, `$TTL`, `@`, multiline `(...)`, RFC 3597 `\# len hex`, DNSSEC, SVCB/HTTPS), and canonical `format_zone` |

## Feature & Parity Matrix vs `hickory-dns/crates/proto`

| Area | `dns_wire` v0.1.0 | Notes |
|---|---|---|
| 12-byte Header + `QR`/`AA`/`TC`/`RD`/`RA`/`Z`/`AD`/`CD` + OpCodes + 12-bit RCodes | Full | Zero-alloc `peek_header`, `validate_header`, `encode_header_into` |
| `Name` validation, escapes, hierarchy, RFC 4034 §6.1 canonical `Ord` | Full | Verified against all 9 RFC 4034 §6.1 official vectors |
| Wire decompression anti-DoS | Full | Rejects forward pointers, OOB targets, self/label-advance cycles, hop depth `> 128`, reserved tags, names `> 255` B |
| RFC 1035 compression + RFC 3597 non-compression | Full | `std.SecureMap` suffix table; never compresses inside SRV/CAA/NAPTR/SVCB/HTTPS/DNSSEC/Unknown RDATA |
| Classic RDATA (`A`, `AAAA`, `NS`, `CNAME`, `PTR`, `MX`, `TXT`, `SOA`, `SRV`, `CAA`, `NAPTR`, `HINFO`, `SSHFP`, `TLSA`) | Full | Wire decode/encode + zonefile parse/format |
| `SVCB` / `HTTPS` (RFC 9460) | Full | `mandatory`, `alpn`, `no-default-alpn`, `port`, `ipv4hint`, `ech`, `ipv6hint`, `keyNNNNN`; Appendix A.1 two-stage escaping & Appendix D vectors |
| `EDNS0` OPT (RFC 6891) | Full | `ClientSubnet` (RFC 7871), `Cookie` (RFC 7873), `Nsid` (RFC 5001), `Padding` (RFC 7830), `ExtendedDnsError` (RFC 8914), `Unknown` |
| `DNSSEC` wire records (`DNSKEY`, `DS`, `RRSIG`, `NSEC`, `NSEC3`, `NSEC3PARAM`) | Full | Exact RFC 4034 Appendix B `key_tag` (verified on IANA KSK-2017 `20326`) & §4.3 `NSEC` bitmap wire vector |
| RFC 3597 Unknown RRtypes | Full | Lossless wire bytes, `TYPEnnn`/`CLASSnnn`, generic `\# len hex` zonefile support |
| TCP framing (RFC 1035 §4.2.2) & DoH (RFC 8484) | Full | `encode_tcp_framed` / `decode_tcp_framed`, `encode_doh_query_param` / `decode_doh_query_param` |
| RFC 1035 Master Zonefile | Full | `$ORIGIN`, `$TTL`, `@`, multiline `(...)`, `;` comments, TTL shorthands, escapes, canonical `format_zone` |
| DNSSEC cryptographic signing/verification, TSIG/SIG(0), async UDP/TCP/TLS/QUIC I/O, `$INCLUDE` disk reads | Out of scope (Phase 2 / host layer) | Deliberately omitted to preserve `caps: []` sans-I/O purity |

## Known Limitations

- **No filesystem/network I/O:** By design (`caps: []`), `$INCLUDE` directives return `DnsError.UnsupportedDirective` rather than reading from disk, and transport sockets live in caller/host layers.
- **DNSSEC cryptography:** `dns_wire` encodes, decodes, validates structure, and computes RFC 4034 `key_tag` values for all DNSSEC RRtypes, but does not perform RSA/ECDSA/Ed25519 signature verification or SHA digest signing.
- **TSIG / SIG(0) / legacy RRtypes:** Obsolete or specialized RRtypes not listed above (e.g. `LOC`, `CERT`, `TSIG`, `DNAME`, `CSYNC`, `ANAME`) are preserved losslessly as `RData.Unknown { rtype, data }` per RFC 3597.

## Verification

```sh
blood check
blood test --engine vm
blood lint
```

<!-- blood-libs:benchmarks:start -->
## Benchmarks (Blood `v0.0.26` / pkg `v0.1.0` vs Rust `1.101`)

Measured on Linux x86_64 (AMD Ryzen 9 9950X3D, Ubuntu 24.04 Docker, Clang 18.1.3, LLD/`wasm-ld` 18.1.3, `rustc 1.101.0`, Node.js v22.24.0 V8, `wasm-opt` 108, `gzip -9 -n`) against `hickory-proto` 0.26.4 + `critical-section` 1.2 using identical fixtures, identical FNV-1a 64-bit output checksums (`1018478517762231413`), ABBA interleaving, and `5×` liveness gates. Full harness and all 340 libraries: [`Blood-Libs/benchmarks`](https://github.com/Blood-Libs/benchmarks).

**Workload:** 73-dns-wire Benchmark Workload (RFC 1035 / RFC 6891 DNS Wire Decode, Inspect & Canonical Re-Encode)

| Metric | Blood `v0.0.26` (`0 unsafe`) | Rust `1.101` (`lto=fat`) | Comparison |
|---|---:|---:|---|
| **Native x86_64 speed** (median, 15 ABBA) | 0.454 ms/call | 0.974 ms/call | **Blood 2.15× faster** |
| **Native Peak RSS** (`/usr/bin/time -v`) | 1888 KiB | 2216 KiB | -15% |
| **Native ELF binary** (stripped release) | 252.6 KiB | 626.5 KiB | -60% |
| **Release build time** (cold) | 2.3s | 8.7s | 3.8× faster Blood build |
| **WASM32 speed** (Node V8, 0 host imports) | 1.224 ms/call | 1.513 ms/call | **Blood 1.24× faster** |
| **WASM32 `speed` size** (raw / `gzip -9 -n`) | 115.4 KiB / **37.6 KiB** | 365.2 KiB / 122.1 KiB | -69% gzip |
| **WASM32 `size + wasm-opt -Oz`** (raw / gz) | 60.0 KiB / **26.2 KiB** | 282.6 KiB / 112.3 KiB | -77% gzip |
| **Native LLVM test suite** (`--engine native`) | `ok listed=0 picked=18 executed=18 passed=18 failed=0 skipped=0 refused=0` (1.08s) | — | 0 failed, 0 refused |

> **Honest note:** **Blood is 2.15× faster natively** (`0.454 ms` vs `0.974 ms`) and **Blood is 1.24× faster in WASM32** (-77% `Oz` gz), with `0 unsafe`, `caps: []`, -60% native ELF, and -15% Peak RSS.
<!-- blood-libs:benchmarks:end -->

<!-- blood-libs:sponsor:start -->
## Sponsor

<p align="center">
  <a href="https://nerdofertas.com/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/sponsor-strip-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/sponsor-strip-light.svg">
      <img alt="Maintained and sponsored by Nerd Ofertas (nerdofertas.com)" src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/sponsor-strip-light.svg" width="100%">
    </picture>
  </a>
</p>

Maintained and sponsored by [Nerd Ofertas](https://nerdofertas.com/).
<!-- blood-libs:sponsor:end -->

## License & Credits

Licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE.md](NOTICE.md) for upstream attribution to `hickory-dns/hickory-dns` (`MIT OR Apache-2.0`) and the full list of IETF RFCs implemented.
