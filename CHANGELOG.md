# Changelog

All notable changes to `dns_wire` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-30

### Added
- **DNS Wire Header (`header.blood`, `error.blood`):** Full 12-byte RFC 1035 / RFC 4035 / RFC 6891 header codec (`id`, `QR`, `OPCODE`, `AA`, `TC`, `RD`, `RA`, `Z`, `AD`, `CD`, 4-bit + extended 12-bit `ResponseCode`, section counts) with zero-allocation fast-path helpers (`peek_header`, `validate_header`, `encode_header_into`) verified under `@budget(max_heap_allocs: 0)`.
- **IPv4 / IPv6 (`ip.blood`):** Pure `Ipv4Addr` and `Ipv6Addr` parsers and RFC 5952 canonical formatters supporting `::` compression and embedded IPv4 literals.
- **Domain Names & Anti-DoS Compression (`name.blood`):** `Name` with RFC 4343 case-insensitive `Eq`/`Hash`/`SipHash`, RFC 4034 §6.1 canonical `Ord`, RFC 1035 presentation escaping (`\.`, `\\`, `\DDD`), anti-DoS wire decompression (rejecting forward pointers, out-of-bounds pointers, direct/label-advance pointer cycles, hop chains `> 128`, reserved label bits, labels `> 63` B, names `> 255` B), and HashDoS-resistant RFC 1035 compression via `std.SecureMap` (`caps: []`) obeying RFC 3597 §4.
- **EDNS(0) (`edns.blood`):** RFC 6891 OPT pseudo-record (`udp_payload_size`, `extended_rcode`, `version`, `dnssec_ok`, `z_flags`) and typed EDNS options: `ClientSubnet` (RFC 7871), `Cookie` (RFC 7873), `Nsid` (RFC 5001), `Padding` (RFC 7830), `ExtendedDnsError` (RFC 8914), and lossless `Unknown`.
- **Resource Records, DNSSEC & SVCB/HTTPS (`rdata.blood`, `message.blood`):** Full wire encode/decode for `A`, `AAAA`, `NS`, `CNAME`, `PTR`, `MX`, `TXT`, `SOA`, `SRV`, `CAA`, `NAPTR`, `HINFO`, `SSHFP`, `TLSA`, `SVCB`, `HTTPS` (RFC 9460 with strict key ordering, `mandatory` self-consistency, and all standard `SvcParam`s), `OPT`, `DNSKEY` (with exact RFC 4034 Appendix B / B.1 `key_tag`), `DS`, `RRSIG`, `NSEC` (RFC 4034 §4.1.2 Type Bit Maps), `NSEC3`, `NSEC3PARAM`, and RFC 3597 lossless `Unknown`.
- **Framing & DoH (`message.blood`):** RFC 1035 §4.2.2 TCP 16-bit length-prefixed framing (`encode_tcp_framed`, `decode_tcp_framed`) and RFC 8484 DoH helpers (`encode_doh_query_param`, `decode_doh_query_param`, `encode_doh_wire`, `decode_doh_wire`).
- **Master Zonefile (`zone.blood`):** Pure RFC 1035 §5 zonefile lexer, parser (`$ORIGIN`, `$TTL`, `@`, relative/absolute names, `;` comments, multi-line `(...)`, TTL shorthands, character-string escapes, RFC 3597 `TYPEnnn \# len hex`, DNSSEC, SVCB/HTTPS), and canonical `format_zone`.
- **Verification Suite:** 18 tests across `wire_tests.blood`, `dnssec_svcb_tests.blood`, `zone_tests.blood`, and `property_budget_tests.blood` covering official RFC 4034, RFC 8484, RFC 9460, and IANA KSK-2017 vectors, malicious anti-DoS packets, `@budget(max_heap_allocs: 0)` proofs, and `std.Tape` property/fuzz tests.
