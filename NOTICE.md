# Third-Party Notices and Attribution

`dns_wire` (`github:Blood-Libs/dns-wire`) is an independent, clean-room sans-I/O implementation written in pure Blood `v0.0.26` (`caps: []`, zero `unsafe`, zero `extern service`, zero external dependencies, compatible with native LLVM targets, the Blood BIR VM, and freestanding `wasm32-unknown-unknown`).

## Upstream Reference Studied

- **Project:** [Hickory DNS (`hickory-dns/hickory-dns`)](https://github.com/hickory-dns/hickory-dns) — `crates/proto` (`src/op/`, `src/rr/`, `src/dnssec/`, `src/serialize/`)
- **Commit SHA studied:** `6cd05bbc600cee7bd98ea94a08c02ee84f1e4b66`
- **Original License:** Dual-licensed under `MIT OR Apache-2.0`
- **Original Copyright:**
  - `Copyright 2015-2023 Benjamin Fry <benjaminfry@me.com>`
  - `Copyright The contributors to Hickory DNS`
- **Relationship:** `dns_wire` is an independent port/re-implementation in Blood `v0.0.26` informed by the protocol architecture, edge cases, and official RFC test vectors in `hickory-dns/crates/proto`. No Rust source code is copied verbatim; all code in this repository is original Blood source licensed under Apache-2.0, compatible with Hickory DNS's `MIT OR Apache-2.0` terms.

## IETF Specifications & Test Vectors Implemented

1. **RFC 1034 / RFC 1035** — *Domain Names — Concepts, Facilities, Implementation and Specification* (12-byte wire header, domain names, label compression, classic RDATA, TCP 16-bit length framing, master zonefile format)
2. **RFC 1996 / RFC 2136 / RFC 6895 / RFC 8490** — *NOTIFY, Dynamic UPDATE, OpCodes, Extended RCodes, Response Header Semantics*
3. **RFC 2308** — *Negative Caching of DNS Queries (`$TTL` directive & SOA minimum)*
4. **RFC 2782** — *DNS SRV Resource Record*
5. **RFC 2915 / RFC 3403** — *NAPTR / DDDS Resource Record*
6. **RFC 3596** — *DNS Extensions to Support IP Version 6 (`AAAA`)*
7. **RFC 3597** — *Handling of Unknown DNS Resource Record (RR) Types* (lossless unknown RDATA, `TYPEnnn` / `CLASSnnn`, `\# len hex` generic zonefile syntax, prohibition of name compression inside modern/unknown RDATA)
8. **RFC 4034 / RFC 4035 / RFC 5011 / RFC 6840** — *DNSSEC Resource Records* (`DNSKEY`, Appendix B / B.1 `key_tag` calculation, `DS`, `RRSIG`, `NSEC` §4.1.2 Type Bit Maps & §4.3 wire vector, §6.1 canonical DNS name ordering, `AD`/`CD` flags)
9. **RFC 4255** — *Using DNS to Securely Publish SSH Key Fingerprints (`SSHFP`)*
10. **RFC 4343** — *Domain Name System (DNS) Case Insensitivity Clarification*
11. **RFC 5001** — *DNS Name Server Identifier (`NSID`) Option*
12. **RFC 5155** — *DNSSEC Hashed Authenticated Denial of Existence (`NSEC3`, `NSEC3PARAM`, Base32Hex)*
13. **RFC 5952** — *A Recommendation for IPv6 Address Text Representation*
14. **RFC 6698** — *The DNS-Based Authentication of Named Entities (`TLSA`)*
15. **RFC 6891** — *Extension Mechanisms for DNS (`EDNS(0)` OPT pseudo-record, 12-bit extended RCODE, `DO` bit)*
16. **RFC 7830** — *The EDNS(0) Padding Option*
17. **RFC 7871** — *Client Subnet in DNS Queries (`ECS`)*
18. **RFC 7873** — *Domain Name System (`DNS`) Cookies*
19. **RFC 8484** — *DNS Queries over HTTPS (`DoH` — base64url unpadded `dns` query parameter & `application/dns-message`)*
20. **RFC 8659** — *DNS Certification Authority Authorization (`CAA`)*
21. **RFC 8914** — *Extended DNS Errors (`EDE`)*
22. **RFC 9460** — *Service Binding and Parameter Specification via the DNS (`SVCB` and `HTTPS` Resource Records, Appendix A.1 escaping & Appendix D test vectors)*

## Root Trust Anchor Vector

- The DNSSEC `DNSKEY` test suite verifies `key_tag() == 20326` against the public IANA Root Zone KSK-2017 key material.
