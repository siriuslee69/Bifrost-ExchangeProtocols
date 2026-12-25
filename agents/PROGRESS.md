Commit Message: submodules: pin Tyr-Crypto to bb92c01 and Otter-RepoEvaluation to c33a54d

## 2026-12-24 KeccakXof512 (c = 1024) in AME and FOMKE XHKDF

- Pinned `submodules/Tyr-Crypto` to `bb92c01` and `submodules/Otter-RepoEvaluation` to `c33a54d`
  (both pushed on `nightly`).

Wired Tyr's `c = 1024, r = 576` (`0x1f` domain) Keccak-f[1600] XOF (`keccakXof512Tyr`) into AME
and FOMKE under the existing `sha3` primitive in `-d:bifrostSymmetric` with no wire-format bump:

```text
  surface       slot / branch      wire id / bit   compiled when
  ------------  -----------------  --------------  ---------------------------
  AME hash      ahaKeccakXof512    0x05            sha3 in -d:bifrostSymmetric
  AME KDF       akfaKeccakXof512   0x05            sha3 in -d:bifrostSymmetric
  FOMKE XHKDF   xbKeccakXof512     bit 3 (0x08)    sha3 in -d:bifrostSymmetric
```

- Preserved `xhkdfDefaultBranches` (`{xbBlake3, xbGimli}`) and GB3HKDF byte vectors; layouts
  selecting `akfaKeccakXof512` automatically route FOMKE ratchet derivations through
  `xbKeccakXof512` (`"XHKDF-KECCAKXOF512-v1"`).
- Updated `evaluation/tests/test_ame_build_flags.nim`, `evaluation/tests/test_xhkdf.nim`, and
  `evaluation/tests/test_ame_larger_kems.nim` (end-to-end `Frodo-2688-S512-AES` + `ahaKeccakXof512`
  + `akfaKeccakXof512` AM1A handshake and bidirectional sealed frames).
- Checked: `test_xhkdf` (full + slim without `sha3`), `test_ame_build_flags` (server + slim
  without `sha3` + slim with `sha3`), `test_ame_larger_kems` (server + `-d:bifrostPinnedTyr`),
  `test_ame_preset_layout`, `test_ame_exchange_paths`, `test_ame_change_requests`, `test_fomke`,
  `nim check -d:preset=iot`, and Otter `nim-check.sh` on all modified Bifrost files.

## 2026-12-24 512-bit-secret FrodoKEM slots in AME (wire IDs 0x19..0x1C)

Added Tyr's four `nbar = 16, B = 2` 512-bit-secret (64-byte shared secret, `c = 1024` Keccak XOF,
32-byte `seedA`) FrodoKEM slots (`ad9e59d`) to AME:

```text
  wire id  slot                    token               shared secret  pk / ct B
  -------  ----------------------  ------------------  -------------  -----------------
  0x19     akaFrodo2688S512Aes     frodo2688s512       64 B (512 b)    86,048 /  86,528
  0x1A     akaFrodo5376S512Aes     frodo5376s512       64 B (512 b)   172,064 / 172,544
  0x1B     akaFrodo2688S512Shake   frodo2688s512shake  64 B (512 b)    86,048 /  86,528
  0x1C     akaFrodo5376S512Shake   frodo5376s512shake  64 B (512 b)   172,064 / 172,544
```

- `submodules/Tyr-Crypto` pinned to `ad9e59d` (local `nightly`, unpushed).
- `evaluation/tests/test_ame_larger_kems.nim` now tests all 13 larger KEM slots (`0x10..0x1C`,
  `0x1D` refused), verifies 64-byte shared secrets on `akaFrodo2688S512Aes`, and shards/reassembles
  a ~185 KB combined 4x + `FrodoKEM-5376-S512-AES` hybrid handshake over DAC handshake packages
  with address cookies.
- Checked: `test_ame_build_flags` (server preset + slim `frodo5376s512,mlkem768,x25519`),
  `test_ame_larger_kems` (server preset, scalar release, and `-d:bifrostPinnedTyr`),
  `nim check -d:preset=iot`, and Otter `nim-check.sh` on all modified Bifrost files.

## 2026-12-24 Larger lattice KEM slots in AME (wire IDs 0x10..0x18)

Added all nine larger KEM sets from Tyr (`626744f`) to AME. KEM layout IDs were already one full
byte each (`encodeAmeKemAlgorithms`), so no wire-format version bump or extra byte was needed.

```text
  wire id  slot                 token           family   origin
  -------  -------------------  --------------  -------  -------------------------
  0x10     akaNtruHps40961229   ntru1229        ntru     official NIST Round 3
  0x11     akaMlKem2048         mlkem2048       mlkem    Tyr 2x (k=8, eta=1, du=11)
  0x12     akaMlKem4096         mlkem4096       mlkem    Tyr 4x (k=16, eta=1, du=12)
  0x13     akaSaber8            saber8          saber    Tyr 2x (l=8, mu=2, eP=10)
  0x14     akaSaber16           saber16         saber    Tyr 4x (l=16, mu=4, eP=11)
  0x15     akaFrodo2688Aes      frodo2688       frodo    Tyr 2x (n=2688, sigma=1.20)
  0x16     akaFrodo5376Aes      frodo5376       frodo    Tyr 4x (n=5376, sigma=1.00)
  0x17     akaFrodo2688Shake    frodo2688shake  frodo    Tyr 2x SHAKE matrix
  0x18     akaFrodo5376Shake    frodo5376shake  frodo    Tyr 4x SHAKE matrix
```

- Default KEM slots on a full build remain `[akaFireSaber, akaX25519]` (standard sets stay first in
  `ameKemSlotsStrongestFirst`, with larger sets right behind them so slim builds naming only a
  larger slot still derive a runnable default).
- `config.nims` now sizes both `-d:saberMaxRank` (2/3/4/8/16) and `-d:mlkemMaxK` (4/8/16) from
  `-d:bifrostKems` and pinned `ameLayoutHex`; `kems/mlkem.nim` mirrors `kems/saber.nim`'s
  `mlkemSlotBuilt` and compile-time `presetMlKemTooLarge` check.
- `submodules/Tyr-Crypto` pinned to `626744f` (local `nightly`, unpushed).
- New test: `evaluation/tests/test_ame_larger_kems.nim` (wire IDs `0x10..0x18` + `0x19` refusal,
  full AM1A handshakes + sealed frames for all 9 slots, and a ~100 KB combined 4x hybrid handshake
  sharded and reassembled through DAC handshake packages with address cookies).
- Checked: `test_ame_build_flags` (plain scalar, `-d:preset=server`, and three slim builds including
  `lightsaber,mlkem768,x25519`, `saber8,mlkem2048,x25519`, `frodo5376,x25519`),
  `test_ame_larger_kems` (server preset, scalar release, and `-d:bifrostPinnedTyr`),
  `test_ame_preset_layout`, `test_ame_exchange_paths`, `test_ame_change_requests`,
  `test_ame_handshake_package`, `test_ame_dac_handshake`, and `nim check -d:preset=iot`.

## 2026-12-24 Larger keys by default

```text
  where                    before               now                  iot presets
  -----------------------  -------------------  -------------------  -----------
  default signature        Ed25519 + Falcon-512 Ed25519 + ML-DSA-87  unchanged
  sealed letters           X25519 + ML-KEM-768  X25519 + ML-KEM-1024 -
  default handshake        5.3 ms, 9,475 B      1.3 ms, 28,750 B     unchanged
```

- Both ends of a link that uses the default must be updated together, and an identity made with the
  old default has no ML-DSA-87 key: make a new one, or name its algorithms.
- Letters: a prekey from before still opens and receives (archive/level2/letters.nim, Def. 4).
- Problem found on the way: a letter's key took the DEFAULT signature slot in, so a new default made
  every waiting letter unreadable. Letters now name their slots; two kept letters in
  `evaluation/tests/fixtures/` hold both formats down.
- Checked: all 85 test files; the layouts of the presets default, server, iot and iot-min printed.

## 2026-12-24 AME against TLS 1.3

`nimble benchVsTls` runs full handshakes and messages of AME and of OpenSSL over the same TCP
sockets, vector code and plain code. The tables and what is not equal: docs/benchmarks.md.

```text
  vector code                             before     now      TLS 1.3
  --------------------------------------  ---------  -------  -------
  handshake X25519 | Ed25519              2.59 ms    0.26 ms  0.35 ms
  handshake with HQC-5 in it              88 ms      9.0 ms   -
  the default (Falcon-512 in it)          7.61 ms    5.4 ms   -
```

On an open connection a question of 100 bytes and its answer take 40 us with AME, 10 us with TLS.

- `sendAtOnce` (transport/tcp_ops.nim): before it, every handshake waited 41 to 46 ms more, because TCP
  held small frames back until the other side had answered (Nagle's rule).

- `readExactSocket` (transport/socket_read.nim): a frame is read straight into its own memory.
- Ciphers have an in-place form (`ameCipherXorInPlace`); a package is copied once, not four times.
- `copySpan(A, offset, count, label)` is the one checked way to cut bytes out.
- Checked: all 85 test files; the comparison itself in both builds.

## 2026-12-24 Handshake shards in bursts

A large handshake message is cut into about 24 shards. A pause of 1 ms followed EACH of
them, and a server that answered on its loop stood still for 25 ms per caller. Now ten
go out in a row, then 1 ms (`ameHandshakeBurst`, handshake_package.nim). Checked with the
four test files that use the packages.

## 2026-12-24 The cost of one frame

Measured from Nebel: every AME frame cost about 110 us on each side, whatever its size.

```text
  where it went                          what it is now
  -------------------------------------  ------------------------------------------------
  key derivation, byte by byte           whole blocks (`appendBytes`), one purpose context;
                                         a chain step 28 -> 14 us, a message 47 -> 25 us
  the whole ratchet copied for each      only the chain (and, on arrival, the held keys)
  seal and each arrival                  that the frame can change
  the peer address looked up per send    remembered in the system's own form
  64 KB made and wiped per arrival       one buffer per thread, only what came is copied
  missing chunks counted after each      `DacPackageReceiver.missing`, a number
  new threads for every file             Fylgia's crew (`threads/crew`), at most `tc` at once
```

The derived bytes are the same as before (compared before and after). New calls:
`dacPackageManifestOf`, `dacPackageChunk`: a sender that cuts a chunk when it is asked for
one, and makes no parity it never sends. `missingChunkCount(R)` is now `R.missing`.
Checked: all 85 test files, testMinimalAme, testHandshakeFlags, testPresetLayout, testDacFlag,
testDanger, testMitm, examples.

## 2026-12-24 One request, two ways to send it

`requestProblem` and `encodeRequest` (http/level2/https_client.nim) are exported. Verdandi-VersionControl
sends the same request over a plain socket when a git server runs on the same machine; the check that no
stranger's text becomes a second request line must not exist twice.

## 2026-12-24 The TLS server key no longer leaks through time

Tyr's pin moves to aefaa66. What that changes here:

```text
  what                                   before                       now
  -------------------------------------  ---------------------------  ----------------------------------------
  TLS 1.3 server signature, P-256        time showed the nonce        same time for every nonce, 4 times faster
  TLS 1.3 server signature, RSA          no blinding                  blinded base and exponent
  ACME account key, request key          a bigint                     P256Scalar: 32 bytes, checked once
  HQC slots (akaHqc1, 3, 5)              specification of 2025-08-22  specification of 2026-10-12 (v5.1.1)
```

For importers: `AcmeAccountKey.d`, `accountKeyFromScalar`, `signEs256`, `jwsFlattened` and
`signTls13CertificateVerifyEcdsaP256` take `P256Scalar`; `p256ScalarFromBytes` makes one from 32 bytes. The key
files (PEM) are the same as before. An HQC peer or stored HQC key from an older build does not work with this one
(README, issue playbook).
New test: every built KEM slot runs a round trip through AME; before, only ML-KEM-768 and X25519 did.
Checked: all 85 test files, sibling Tyr; the 19 TLS, ACME, AME and SMTP-TLS files again with
-d:bifrostPinnedTyr; testNativeTlsInterop (OpenSSL); testMinimalAme.

## 2026-12-23 Slimmer, same bytes on the wire

```text
  what                                      before                          now
  ----------------------------------------  ------------------------------  -------------------------
  failures handed upwards                   3 lines each                    x.orReturn (Fylgia)
  the calls every KEM / signature repeats   written in 8 files              kemCalls, sigCalls
  little-endian readers                     about 20, one set per record    WireReader (byte_codec),
                                                                              readU16Le/U32Le/U64Le
  DAC ids -> enum                           5 routines                      dacFromId[T]
  TLS big-endian writers                    3 copies                        tls13/codec
  identity and authority keys               the loop written 4 times        addSigningKeys
```

For importers: `dacRepairModeFromId(x)` and its four sisters are `dacFromId[DacRepairMode](x)`.
Texts of refused records changed ("dump record is truncated").
Checked: 85 test files, 1039 OK; testDanger 77, testFomke 59, testMinimalAme 135, testDac 160,
testHandshakeFlags 28.

## 2026-12-13 The rest of the per-file findings

- `otter fix decls` over src, evaluation, examples and tools. No behaviour changed.
- tools/test_*.nim were not tests: android_lan_ip_check, tls13_openssl_server_peer, tls13_openssl_client_peer.
- Checked: nimble test 1039 OK, runExamples, testMinimalAme, testNativeTls, testNativeTlsWebpki,
  testNativeTlsInterop (against OpenSSL), testDanger. Not run: androidLanTest (needs a phone).

## 2026-12-13 Otter's whole list for this repo

Asked: work off what Otter finds. Done; the gate prints no finding.

```text
  section         before   what was done
  --------------  ------   ----------------------------------------------------------
  ANSWER SHAPES   43+14    Answer[T] (Fylgia); StreamRead[T] for what is read off a
                             stream and may need more bytes; (ok, err) for the rest
  KINDS           9        one type where several held the same; 4 kept, with a reason
  FAMILIES        17       one routine with a parameter each
  LAYOUT          48       routines beside their users; exchange_wire.nim split off
  OVERSIZED       4        bfx2/reader.nim 436 -> 290 lines, client_socket in steps
  ROLES, CONFIG, STATE, DEAD CODE, SECRETS, NESTING, PLACEHOLDERS   used, removed or marked
```

What a program that imports Bifrost has to change on its next pin:

```text
  gone                                          instead
  --------------------------------------------  -------------------------------------------
  TcpFrameResult, TlsExchange (.payload)         Answer[ByteSeq] (.value)
  FomkeJumpResult                                Answer[uint64]
  FomkeDurableMessage, FomkeDurableOpen          Answer[FomkeMessage], Answer[ByteSeq]
  DkimSignResult (.signature), DkimKeyResult     Answer[string], Answer[RsaPublicKey]
  Tls13RecordResult, ...HandshakeResult, ...     StreamRead[T] (ok needMore consumed value err)
  Tls13SocketResult                              tuple[ok, err]
  Tls13ClientOutput, Tls13ServerOutput           Tls13Output
  HttpHeaderPair, HttpHeader, MailHeader         HeaderField (name, value)
  ClientResponse, HttpsReply, AcmeReply          HttpReply; toAcmeReply -> accepted
  decodeBfxEnvelope's (header, payload) tuple    Answer[BfxEnvelope] (.value.header ...)
  ameTierCipherSlots, ameTierMacSlots            ameFamilySlots(F, mask)
  encode/decodeAmeExchange...                    same names, now in ame/level1/exchange_wire
```

`configs/iot.toml` and `iot-min.toml` no longer build with `danger`. Measured on the
probe (x86-64, stripped): 237.8 -> 247.2 KB and 210.4 -> 221.2 KB of code. Ten
kilobytes are the price of refusing a stranger's wrong length; README "Tiny devices"
holds the new table.

Dropped from TODO, on purpose: "enrollment in relay rmGroup claims". A claim already
comes over a live AME session, so its sender's key was checked by the handshake (a
wrong key or an expired certificate does not get one), and only the neighbours the
operator names (`setRelayGroupClaimers`) may claim. A second roster inside the relay
would decide the same question twice.

Checked: nimble test 1039 OK; testTls 28, testMinimalAme 135, testHandshakeFlags 28,
testPresetLayout 16, testDacFlag, testFuzz 31, testDanger 77, testNativeTls 17,
testNativeTlsWebpki, testDowngrade 13: all exit 0.

The number, text and hex helpers of byte_codec come from Fylgia's `protocols/io/le_bytes`
(98181aa) and are handed on from here; lan_message and archive/level0/body lost their copies.

Last problem: `nim check` does not see code behind `-d:ssl`; test_transport_ops.nim
still read `.payload` there. Check with that switch too.

## 2026-12-12 Plan

Restore soak testing and verify complete archive files. Check the affected tests and Otter reports.

## 2026-12-12 Soak and archive consumers

Tyr 90b80da supplies the checked GC safety declaration. The soak client
passes nim check. nimble soak --seconds=10 completed with induced loss,
35 server handshakes and 1239 completed packages. This is a smoke run.
Rune-Pragmas 83545f0 matches the workspace.

openArchiveFile checks the manifest, positions, lengths and streamed
content digest before returning any bytes. openArchiveGroupMember binds
the expected group to the signed place and checks the author's roster
or enrollment and signature. All 24 archive contact tests and all ten
examples passed. Cleared the soak build task, the missing file reader
and the archive part of the enrollment task. Relay policy is unchanged.


## 2026-12-12 Plan

Correct stale imports found by runExamples. Exercise key authorization locally
and make a staging order an explicit choice. Recheck the protocol tests.

## 2026-12-12 ACME example

- Switched the example to the live protocols imports. The default computes
  an HTTP-01 response offline. Staging requires explicit terms acceptance and
  caller-supplied names. A new output folder keeps earlier keys intact.
- All ten examples ran with nimble runExamples and the six ACME protocol
  checks passed. No order was placed. The previous full suite still covers
  the unchanged library.


## 2026-12-12 Plan

Separate the steps of the controlled TLS handshake. Check the existing public calls with regression tests, compare release timings with Otter and review its findings against the source.

## 2026-12-12 Protocol review

- The in-memory TLS driver now separates hello, identity, signature and Finished.
  Both directions use one Finished routine. Each endpoint keeps its own transcript.
  The original client key digest is pinned by the foundation test.
- Linux, Nim 2.4.0. nimble test passed 1034 checks (1033 before), testNativeTls
  passed 17, both OpenSSL interop runs passed. The desktop test client builds
  with nimble buildWebui, which supplies the WebUI path missing from bare nim check.
  The soak client still fails the compiler's GC safety check through Tyr HQC.
- Otter dropped controlled_handshake from oversized files. It still reports
  18 triple nesting sites, 48 layout findings and 299 of 2288 routines outside
  its test graph. noteAmeHandshakeRecord is the default no-op progress hook.
- Otter compareAlgorithmsStable, release build, deterministic foundation fixture,
  10 exchanges per sample, 11 samples, median of five paired runs. About 2.62 ms
  before and 2.61 ms after. No network I/O in this measurement.

## 2026-12-08 Answer[T] replaces the hand-made (ok, X, err) tuples

Checked first, before any change: nimble test 1027 OK, 0 failed (as on 2026-12-06).
Found: test_acme_protocol.nim passed but no task ran it; it is in `nimble test` now.

```text
  what                                             how many   by
  -----------------------------------------------  ---------  ---------------------------
  tuple[ok: bool, x: T, err: string] -> Answer[T]  92 sites   otter fix answers . --write
    (return types, variables, parameters)          59 files
  readers .x -> .value                             150 + 5    the same (README)
  type mismatches answered by the compiler loop    55         the same (fromTuple for
                                                                Tyr, Eir and Fylgia calls)
  imports of protocols/containers/answer           15         the same
```

Checked after: nimble test 1033 OK, 0 failed (1027 + the ACME test); testMinimalAme 135,
testHandshakeFlags 28, testPresetLayout 16, testFuzz 31, testDanger 77, all OK. No wire
byte changed: only the shape a routine hands back to its caller.

Fylgia-Utils pin moved e1944e5 -> cf0b107 (fromTuple: an old tuple of a routine in
another repository, as an Answer).

Not changed: 64 tuples with two or more values beside ok and err (they need a named
object first) and 43 declared result objects. ANSWER SHAPES lists them.


## 2026-12-06 DONE: the rest of the TCP/DAC twins (the plan below)

```text
  step  what changed                                             commit
  ────  ───────────────────────────────────────────────────────  ───────
  1     TcpAddress, UdpAddress, initTcpAddress, initUdpAddress    7bc4099
          gone; TransportAddress / initTransportAddress only
  2     Datagram {payload, remote}; recvUdpDatagram,              a50f91e
          recvDacFrameBytes, recvAmeHandshakeDac answer
          Answer[Datagram]
  3     handshake_driver.nim: driveAmeInitiator /                 18b2511
          driveAmeResponder over a link (sendAmeHandshakeRecord,
          receiveAmeHandshakeRecord; generic, no closures).
          handshake_tcp/dac keep only their link and admission
  4     AmeClient {carrier, connection, socket, remote, tls};     be6cc89
          connectAmeClient(c, ...), wrapAmeClient(c, ...)
```

Checked: nimble test 1027 OK, 0 failed (same count as before); testMinimalAme 135,
testHandshakeFlags 28, testPresetLayout 16, all OK. test_ame_tcp_handshake and
test_ame_dac_handshake pass unchanged (only the client test names changed). No wire byte
changed: TCP still opens with a hello, DAC with a probe.

What a TCP initiator checks got stricter by one line: a retry's cookie is now read by
readAmeHandshakeCookie (session id and cookie length checked), as DAC already did.
Nebel's client walk (its third copy) now runs on the same driver through its own link.
Two DAC texts changed: a silent wait now ends with "AME handshake got no <record>: <last
error>" (the old "did not arrive" stays inside it, which soak_server.nim matches), and a
responder whose one resend of its server hello fails now stops instead of waiting again.

### The plan (written before the code)

```text
  step  what                                                      where
  ────  ────────────────────────────────────────────────────────  ──────────────────────────
  1     TcpAddress, UdpAddress, initTcpAddress, initUdpAddress     transport/, all callers
          go; TransportAddress / initTransportAddress remain.
          format*/parse* stay: they differ (scheme, brackets)
  2     Datagram {payload, remote} (rawData) in transport/types;   transport/, dac/level0
          recvUdpDatagram and recvDacFrameBytes answer
          Answer[Datagram]; UdpDatagramResult and
          DacFrameBytesResult go
  3     one handshake driver (level3/handshake_driver.nim) walks   ame/level3
          hello -> retry -> answer -> finish -> accept against a
          link of two hooks (send one record; await one of the
          wanted records). TCP link: one read, no resend. DAC
          link: source + session filter, stray bound, resend.
          Admission (who may start) stays per carrier: TCP has one
          peer, DAC answers probes from anyone without state
  4     one AmeClient {carrier, connection, remote, case carrier:  ame/level2/carriers.nim
          tcp socket + tls | dac socket}; a dac-only build still
          compiles no std/net stream socket
  5     Nebel: pin, Answer[Datagram] readers, AmeClient fields,    Nebel
          value results of Outcome -> Answer[T], outcomeOf goes
  6     Eris: DacAddress -> TransportAddress; Fjord: TcpAddress    Eris, Fjord
```

No byte on the wire changes: the TCP client still opens with a hello, the DAC client with a
probe. Checked by the unchanged handshake tests and the full suite after each step.

## 2026-12-05 DONE: AME and DAC compressed (the plan below)

```text
  step  what changed                                             commit
  ────  ───────────────────────────────────────────────────────  ───────
  1     WireReader + appendSmall/appendLarge in byte_codec;       f729cd7
          ~25 local readers and writers gone
  2     AmeAlgorithmList[E] (six lists), one initAmeAlgorithms,   a7731ed
          masks are array[AmeFamily, uint8], AmeKeypair, one info
          table per family (algo_info.nim)
  3     DacShard {kind: data|parity|repair}; one codec            ba4549e
  4     carrier as a value: sealAmeFrame/openAmeFrame and four    f82b8fc
          exchange routines take `c`; DacAddress -> TransportAddress;
          AmePacket.remote; carrier_set.nim holds -d:bifrostCarriers
  5     one AmeIdentityBlock and one reader for both sides        620c016
  6     Answer[T] (Fylgia): openAmeFrame -> Answer[AmePacket],    d193e5b
          group repair -> Answer[seq[uint16]]
  7     roles by what a type IS (44 preparedData, 24 truthState,  af9d877
          5 decision); ame/types.nim split into six types_*.nim   fa6785a
```

Every step: nimble test 1027 OK, 0 failed (baseline 1027 on 600e0ff); the build-profile tasks
(testMinimalAme, testHandshakeFlags, testPresetLayout) pass. No wire byte changed.

Kept on purpose, with the reason:
- AmeAuthorityKey / AmeIdentityKey: two roles of issueAmeIdentityCertificate; one type would let
  them be swapped. AmePinnedPeerIdentity: the public half; it cannot hold a secret.
- DacScenarioPreset: a private table row in print order (`# otter: kind keep`).
- The build-flag dispatchers (`when akfX in ameKemsBuilt`): fragmented compilation.

Left for later (agents/TODO.md): one handshake driver and one client for both carriers;
TcpAddress/UdpAddress aliases; DacFrameBytesResult/UdpDatagramResult -> Answer[Datagram]
(their callers read `.payload`/`.remote` through inferred variables: Nebel 50 sites).

## 2026-12-05 PLAN (done above): compress AME and DAC

Measured: AME 15 059 lines, 81 objects; DAC 4 490 lines, 35 objects; 83 of ~130 types tagged
truthState. Bottom first; the bytes on the wire do not change by one bit (KAT, fuzz, handshake tests).

```text
  step  what                                                      where
  ────  ────────────────────────────────────────────────────────  ──────────────────────────────
  0     KINDS check finds the groups below (answer sheet)         Otter
  0     Answer[T] {ok, value, err}                                Fylgia (done 2026-12-05)
  0     decision role (what an actor decided)                     Rune-Pragmas (done 2026-12-05)
  1     one byte Cursor {data, pos, err}: ~25 local readers go    byte_codec.nim
  2     AlgoList[E] for the six algorithm lists; one info table   ame/level1
          per family (name, token, family, built); AmeKeypair
  3     DacShard {kind, ...} for chunk, parity shard, repair      dac/level1
          chunk; DacScenarioPreset goes
  4     carrier as a value: 11 Tcp/Dac twin routines -> one;      ame/level2, level3
          AmeAddress; AmePacket.remote; one handshake driver
  5     AmeIdentity (3 types -> 1) + public(); one identity block ame/level3
  6     Answer[T] for the result objects; Step[K] (decision) for  protocols/types.nim
          DacLinkStep, AmeDacRelayStep, AmeLivenessOutcome
  7     types.nim -> types_<subject>.nim, roles retagged by what   ame/, dac/
          a type IS (Agent-Conventions, "Type Roles")
  8     Nebel: renames (AmeIdentity, AmeAddress, the twins)        Nebel
```

## 2026-11-26 An HTTPS client (for a native certificate client in Torii)

New: `tls13/trust_roots` (a PEM bundle -> the usable roots; skips and counts the rest; `$SSL_CERT_FILE` or the
usual places), `tls13/client_socket` (one request over a blocking socket, one deadline for everything, reply
capped), `http/level1/client_response` (status, headers, body by Content-Length, chunked through the existing
hardened `feedChunked`, or until close; every size bounded), `http/level2/https_client` (`httpsRequest`; host,
method, path and header text are checked before a socket is opened), `tools/https_get.nim`.
Changed: the ClientHello now carries a random 32-byte session id and `psk_key_exchange_modes`, with the server
name first (what browsers and OpenSSL send), and the client CHECKS that the ServerHello echoes the session id
(RFC 8446 4.1.3; it did not before).

What went wrong on the way, so nobody repeats it: the first version of the driver stalled for 15 s against
example.org, github.com and Let's Encrypt (Google worked). I blamed the ClientHello and changed it three
ways; none of it mattered. The cause was `Socket.recv(buf, 16384, timeout)`: Nim waits until 16384 bytes
have come, a server flight is shorter, so the answer sat unread until the deadline. `readAvailableSocket`
(already here) takes what is there. The hello changes were kept because they are what RFC 8446 and browsers
do, not because they fixed anything. (Torii's lab_http.nim has the same warning in its header.)

Checked as run: `test_https_client.nim` 10 tests (offline, a TLS server thread on 127.0.0.1: a small reply, a
100 KB chunked reply, a POST, a certificate for another name and an untrusted root refused, a server that hangs
up and one that is silent fail inside the time given, nine ways a request could become two refused before any
socket; the response reader's refusals; the bundle loader). By hand with `tools/https_get.nim` against the REAL
servers: acme-staging-v02 and acme-v02.api.letsencrypt.org (the all-ECDSA chain with P-384 intermediates: this
needs Tyr's ecdsa_p384), www.google.com, github.com, example.org: status 200, chain verified against this
machine's 107 usable roots (11 skipped). Still green: test_tls13_foundation 16, unverified 9, downgrade 6, webpki
21, identities 7, big_reply 3, socket_server 2, server_pem 5, smtp_server_tls 6.
NOT run: Fjord's tests against this Bifrost (Fjord pins its own Bifrost and does not build against this sibling
here: a missing Fylgia path); Windows (there is no system bundle: `loadRootsFile("path")` names one).

## 2026-11-26 PLAN: the ACME client (RFC 8555) in `protocols/acme`

Job: get a certificate for names the caller owns, with no certbot. Torii will call it; it never opens a window,
a daemon or a disk file (the caller reads and writes files and serves the challenge answers).

```text
  acme/types.nim              AcmeConfig, AcmeAccountKey, AcmeHooks, AcmeResult (shapes)
  acme/level0/jose_ops.nim    base64url, JWK, thumbprint, ES256 envelope        (done, RFC 7515 A.3)
  acme/level0/reply_ops.nim   the CA's JSON -> typed values; every URL must be on the directory's own host
  acme/level1/session_ops.nim directory, nonce (badNonce retried), signed POST, account
  acme/level1/sender_ops.nim  the real transport: httpsRequest behind a closure (tests pass a fake one)
  acme/level2/order_ops.nim   order -> http-01 -> finalize -> download -> check key and chain load
  http/level0/https_url_ops   https URL -> host, port, path; same-origin test
```

Hostile input: the CA's bytes. JSON depth and size bounded; a URL on another host is refused (no request is
steered into the machine's own network); a token is base64url or it never reaches the hook (it becomes a file
name in Torii); Retry-After is clamped; every wait is counted. Tests: offline (a fake CA that verifies every
signature, replays nonces, answers badNonce, invalid, garbage) and live against Pebble (nix: pebble 2.6.0).
Torii switches over only after the user's staging run; certbot stays its default until then.

## 2026-11-20 one request could end a web server (found by Torii's attack lab)

`parseChunkSize` (src/protocols/http/level1/chunked_ops.nim) multiplied up to 16 hex digits into an
`int64`: `FFFFFFFFFFFFFFFF` passed the digit check (`seen > 15` allowed the 16th digit) and then
`v * 16 + d` overflowed. In a normal build an overflow raises an `OverflowDefect`. A Defect is not
a `CatchableError`, so no handler on the way up caught it and the process ended: ONE request with
`Transfer-Encoding: chunked` and that chunk size stopped the server for everybody (Torii, and any
program that reads HTTP through Bifrost).

- Fixed: the size has at most `maxChunkSizeDigits` = 15 digits (below 2^60), so the arithmetic cannot
  overflow; a longer one is "malformed chunk size" and the connection is answered 400 and closed.
- Test: `test_http_protocol` "a chunk size too long for a number is refused, never raised" (16 to 40
  digits of F and of 8, and 15 digits against a small cap). Run against the old code it dies with
  `over- or underflow [OverflowDefect]`; with the fix it passes.
- Found by: Torii-Webserver `evaluation/stress/attack_live_torii.nim`, the case "a chunk size that
  overflows" (18 F's). Bifrost's own fuzz test did not reach it.

## 2026-11-19 (evening) the door rules (Otter `doors`) applied to Bifrost

Nebel's docs/attack_classes.md, class rules. Otter's `door-check.sh` found 46 places at the first
run and 12 after it was tuned (see Otter's PROGRESS); now 0.

```text
  what                                              where
  ------------------------------------------------  ----------------------------------------
  the address reader (SourceAddr, parseIpv4/6,       moved to Fylgia-Utils protocols/intake/
    foldMapped, hostGroupKey) -- one place says       address.nim, so `Who` (Fylgia) has ONE
    which addresses are the SAME sender               source; its 12 tests moved with it
  relay/restriction_address.nim                      keeps only sourceOfAddress (needs the
                                                     UDP type); the other importers read the
                                                     Fylgia module directly (no re-export)
  acceptTcpClient(sock, t, timeoutMs = 30 000)       waitReadable first, TimeoutError after;
                                                     test: test_transport_ops "gives up"
  11 sites that are right for a reason               `# otter: door <word> <reason>` on the
                                                     line: relay dispatch by clear header (4),
                                                     non-blocking or already-waited reads (5),
                                                     the one future waited with withTimeout (3)
  submodules/Fylgia-Utils                            pinned to 4468745 (intake). NOT on a remote
                                                     until Fylgia is pushed.
```

Run: 9 test files (relay restriction x3, super_fast_udp, fast_extra_frame, slow_extract_encrypt,
handshake_package 9, accept_among 8, transport_ops 25, ame_tcp_handshake 7) all OK. Not run: the rest
of the suite.


## 2026-11-19 (third session) evaluation/stress

- `evaluation/tests/attack_timing_crypto.nim` -> `evaluation/stress/attack_timing_crypto.nim`;
  `evaluation/soak/` -> `evaluation/stress/soak/` (its `../../src` imports are now `../../../src`).
  The rule that sorts a program into tests/ or stress/ is in Proto-RepoTemplate/evaluation/stress/README.md.
  `nimble runStress` (Nimble-Tasks) runs `attack*.nim` and `stress*.nim`; the soak keeps `nimble soak`.
- Compiled after the move: soak_server, soak_run, attack_timing_crypto. NOT run.
- Found: `soak_client.nim` does not compile, before and after the move (`soakClientThread` is not
  GC-safe; the chain ends in Tyr's HQC `computeRoots`). See agents/TODO.md.

## 2026-11-19 Replay, counters and list caps (the open item of 2026-11-18, closed)

Questions 1, 3, 4: `evaluation/tests/test_replay_state.nim`. A replayed frame (50 times), every
single-byte corruption of the next frame (three masks), every cut, a tail and the sender's own frame
fed back are refused, and the whole `AmeSession` stays EQUAL to a copy taken before them
(`receiver == before`); the genuine next frames still open. Every value of every byte of a suite
layout either decodes to at most 8 per family or is a ValueError. Question 2: answered in the
README ("Replay and counters") from relay/super_fast_udp.nim and Nebel's forward.nim; question 5:
`testDowngrade` now also SETS each byte to zero (a zeroed count of signatures is an "unsigned"
handshake): about 74 400 edits in all four modes, 0 weaker, 0 unchanged, 0 crashes.


## 2026-11-19 Default handshake policy and input limits

- The default AME preset requires one post-quantum KEM. Both IoT presets retain
  a zero minimum. Their enabled authentication modes completed handshakes.
- `nimble testDanger` passed for the regular and IoT decoder builds.
- SMTP rejects oversized `SIZE` values at MAIL. During DATA it releases the
  body, sends one 552, and drains up to 1 MiB before closing the connection.
- A small UDP probe gets an address cookie before the client builds its offer.
  Cookie-required responders validate it before allocating a handshake package.
- `nimble test` passed 1,004 checks. The routed handshake example now uses the
  configured layout so it also works with the new default policy.

## 2026-11-18 (second session) chunkyaead: a cut file never opens

```text
  what was wrong (run)                                  what is now true
  ----------------------------------------------------  ------------------------------------------
  manifest cut to fewer chunks opened a shorter file    the last chunk carries flag bit 0, inside the
    (3172 bytes became 3072, no error)                    tag; the open demands it on the last one only
  tag length was read from the chunk file's header      tag length, algorithm, length and "last" come
    (a header edited to 1 byte forced a 1-byte tag)       from the MANIFEST; the header is a claim
  the header was outside the tag                        header (53 bytes, was 52) is absorbed into the tag
  a bad algorithm byte in a chunk file killed the       checked before the enum is built: ValueError
    process (RangeDefect, not catchable)
  chunk names from a manifest were joined to a path     plain file names only; sizes bounded before use
```

Test file: evaluation/tests/test_chunkyaead_cut.nim (10 tests). Against the old source
4 fail and the header fuzz crashes with the RangeDefect; against the new one all pass.
chunkyVersion is 2; version 1 files are refused with "must be encrypted again" (README,
"CHUNKYAEAD chunk file"). No caller outside Bifrost uses encryptFileChunks (grep, 2026-11-18).


## 2026-11-18 Hardening from the attack catalog (user said: do the open items)

Source: ../Nebel-DecentralizedDB/docs/attack_catalog.md. Plan, bottom first (Bifrost
is the bottom; Fjord and Nebel follow in their own commits):

```text
  step  what                                          where
  ----  --------------------------------------------  ---------------------------------
  1     hostGroupKey(host): one text per sender       relay/restriction_address.nim
          "203.0.113.7"          -> itself
          "::ffff:203.0.113.7"   -> "203.0.113.7"
          "2001:db8:1:2:a:b:c:d" -> "2001:db8:1:2::/64"
        the forwarder's hostIsFull counts by it       relay/super_fast_udp.nim
        test: two addresses of one /64 share a cap, two /64s do not, IPv4 as before
  2     an SMTP server engine WITH STARTTLS           smtp/level2/server_tls.nim
        (bytes in, bytes out; the switch to TLS 1.3    (socket-free; Fjord's daemon
        drops everything said before it)               and the tests hold the SAME one)
        test: EHLO + STARTTLS + MAIL in one burst -> the MAIL is never seen
  3     certificate and key from PEM text             tls13/server_config_pem.nim
        (Ed25519, RSA, P-256; chain of any length)
  4     a test that a cut-off last chunk is refused   evaluation/tests (catalog row C9)
```

The wait for the TCP calls stays as the user decided (first TODO item).

## 2026-11-16 rmGroup: nobody may claim until claimers are named (user's decision)

The user decided to flip the start value. Plan (bottom first, Nebel only follows):

```text
  what                                    before                  after
  --------------------------------------  ----------------------  ---------------------------
  claimers = []   (the start value)       every neighbour may     NO neighbour may claim; the
                                          claim, first one wins   group stays empty and every
                                                                  frame is refused
  claimers = ["nas"]                      only nas may claim      the same
  a relay in rmGroup and nobody named     any laptop could take   nothing can be taken; the
                                          the phone's place       operator sees "may not claim"
```

Where: `updateRefusal` in relay/relay_node.nim (the one place that reads the list),
the doc comments of `groupClaimers` and `setRelayGroupClaimers`, docs/restriction.md
(2.2), the README issue playbook. Tests that claimed with no list now name "nas":
test_relay_restriction (two tests), test_relay_slow_restriction (one); one new test
pins the new start value. Nebel follows in its own commits: pin move, the message of
its group-needs-claimers refusal (it said "every claim is believed"), docs.
Eris and Fjord do not use rmGroup (grep), so no other caller changes.

Decided (user, 2026-11-16): the TCP timeout calls of the entry below wait until a TCP
server with over 1000 connections exists (agents/TODO.md, first item).


## 2026-11-16 Found by running Nebel's forwarder with 1100 clients (two faults)

Fault 2 (this commit): `recvUdpDatagram` and `readAvailableSocket` waited with
Nim's `selectRead`, even for a zero wait. Nim keeps the sockets of a wait in a
table of 1024 (64 on Windows). A socket numbered 1024 or more is written past the
end of it: a build with glibc's fortify checks is stopped ("bit out of range 0 -
FD_SETSIZE on fd_set", SIGABRT; seen: Nebel's release forwarder died on the first
datagram of client 1000-ish), another build overwrites what lies next to the
table. On Windows the socket is left out and never read.

```text
  what                                   where now
  -------------------------------------  ----------------------------------------
  waitReadable(fds, ms): poll (Linux),   transport/wait_readable.nim (moved here
    groups of 60 (Windows)                 from Nebel, which now imports it)
  recvUdpDatagram, readAvailableSocket   use it
  exported for the programs above        bifrost_exchange_protocols: waitReadable
  test: 1100 sockets, a datagram on      test_wait_readable.nim, built with fortify
    the last one                           checks in the nimble task (the old call
                                           aborts there; checked)
```

Decided (user, 2026-11-16): the TCP calls that hand a timeout to std/net (`recv`,
`connect`) stay on Nim's select for now. Only a TCP server holding over 1000
connections meets the table limit, AME and DAC speak UDP, and the change touches
every TLS read (a raw read of the OS socket would return ciphertext), so it needs
its own pass with the TLS tests. It is the first item of agents/TODO.md.

Fault 1 (commit e60a6ae):

```text
  what was seen                                    why
  -----------------------------------------------  --------------------------------------
  25 of 1100 clients had their datagrams leave     bindUdp set SO_REUSEADDR on every UDP
    the forwarder from a port another client's     socket. A socket asking for port 0 may
    datagrams also left from; home's answer for    then be given a port that is already
    one reached the other                          in use, so two of the forwarder's
                                                   per-client sockets shared a port
```

Fix (bottom first, so Nebel only moves its pin): `bindUdp` no longer sets
SO_REUSEADDR. A port is held by ONE plain socket; sharing a port stays what it
was meant to be, `bindUdpShared` (SO_REUSEPORT, a warning, one client always on
the same holder). Quick restart is not affected: UDP has no waiting period.
Test: test_udp_shared_port, "port 0 never hands out a port that is in use" (opens
as many as the machine allows, up to 1500) and "a second plain bind of a held port
is refused".

## 2026-11-13 PLAN: group enrollment — one enroller key admits public keys into groups

What was asked: ONE public key (an enroller) that lets other public keys enroll
into groups; the operator can also add public keys via a CLI; a predefined public
key list too; reuse the existing AME identities. The operator chose a NEW
enrollment trust module (not the relay rmGroup, not the archive spaces).

Plan (what goes where), all in Bifrost, bottom first, example written first:

```text
  examples/group_enrollment.nim             the API, written before the module
  src/protocols/enrollment/types.nim        GroupEnrollment, GroupRoster, limits
  src/protocols/enrollment/level0/token.nim the enroller-signed admission:
                                            issue / verify / encode / decode
  src/protocols/enrollment/level1/roster.nim membership + add/remove key + codec
  evaluation/tests/test_group_enrollment.nim
  src/clients/cli/enrollment.nim            operator CLI: init / add / list / remove
```

Reuse, not reinvent: the enroller is an `AmeAuthorityKey` (public pin
`AmeAuthorityRoot`); a member is an `AmeIdentityKey` named by `ameIdentityKeyId`;
the admission is signed once per enroller slot with `signAmeMessage` and checked
with `verifyAmeMessage`, exactly like an AME certificate. The protocol module
touches no disk; only the CLI does roster file I/O.

Def (membership): key K is a member of group G when K is in the predefined list,
OR K was added by the operator, OR K holds a valid enroller-signed enrollment
naming (G, K) inside its validity window. Every refusal answers ok/err, never "".

What was done, and how it was checked:

```text
  built                                   proof
  --------------------------------------  -------------------------------------
  enrollment/types, level0/token,         nim-check clean on every new file;
    level1/roster, enrollment.nim           Otter gate: no new findings
  examples/group_enrollment.nim           runs: all three ways in, wrong-group
                                          refusal, both codec round-trips true
  evaluation/tests/test_group_enrollment  21 checks green, incl. truncated /
                                          over-sized token, roster and enroller
                                          bytes, a tampered proof, a dropped
                                          hybrid slot, a wrong enroller root
  src/clients/cli/enrollment.nim          init/add/list/remove exercised on a
                                          temp roster; a bad key id exits 1;
                                          nimble buildCli builds it via cliEntry
```

The enroller key is persisted by the CLI as FILE.key (encodeGroupEnroller); the
roster as FILE (encodeGroupRoster). The protocol module itself touches no disk.
The test is in the hand-picked `test` task; the example is picked up by the shared
runExamples; the CLI is wired through cliEntry.

Deferred by the operator (2026-11-13): wiring groupMemberAllowed into the relay
rmGroup / the archive spaces makes sense but is for next time — it is now an item
in agents/TODO.md. The primitive stays standalone until then.

## 2026-11-12 PLAN: the TODO items that need nobody's decision, plus the operator's answers

What was asked: work through agents/TODO.md, follow the Nim conventions, and use
Otter to verify and optimise. The operator answered the three open decisions:

```text
  decision                     the operator's answer (2026-11-12)
  ---------------------------  -------------------------------------------------
  where to cut (SIZE)          nothing is cut. The generic protocols (tls13, http,
                               smtp, mail) stay even though they add lines. The
                               clients stay too: they are MULTI-DEVICE TEST clients
                               (connection and transfer tests need several machines
                               or VMs, not a local test), not a product client.
                               Mark them as test clients so this is not asked again.
  rmGroup start value          not answered -> keep the recommendation: open for
                               now, flip when Nebel names its claimers. Left as a
                               needs: user item; no code change.
  teaching B2 / B3             do B3 (Fjord imports Bifrost's smtp and mail). For
                               crypto use Tyr's native Nim protocols, NOT libsodium.
```

What was done, and how it was checked (nim-check + Otter + the real tests):

```text
  done                                     where / proof
  ---------------------------------------  ----------------------------------------
  SIZE item closed by the operator's       agents/BORDERS.md now has a `planned cut:
    decision, not by moving code             none` line + a "clients are test clients"
                                            section; src/clients/README.md marks the
                                            folder at the folder itself.
                                            repo-check.sh . now exits 0 (was SIZE).
  RelayBookSave answers ok/err             relay/relay_node.nim: the hook type is
                                            proc(B): tuple[ok, err]; feedRelayRestriction
                                            reads .ok and rolls the book back on a
                                            failed save. test_relay_restriction: both
                                            hooks updated + a NEW regression test
                                            "a save hook that fails rolls the book back
                                            and drops the frame". Suite runs green.
                                            Nebel's TODO (next Bifrost pin) gained step
                                            (6) for its attachGeistBook save closure.
  SECRETS: every src/ candidate looked     archive/level1/keys.nim, ame/level3/
    at and marked                            handshake_transcript.nim, fomke/level1/
                                            chain.nim, fomke/level1/jump.nim — all are
                                            derivation LABELS / a mode name, not keys;
                                            each now carries `# otter:allow`. Also
                                            test_attack_surface.nim (canary) and
                                            test_xhkdf.nim (`# otter:vectors`). Otter
                                            re-measure: those finds no longer reported.
```

Checked by running: test_relay_restriction, test_xhkdf, test_archive,
test_attack_surface — all green after the edits. nim-check on every changed .nim
file: clean. repo-check: clean.

Left in agents/TODO.md, honestly, as still to do (each with its start command):
the remaining SECRETS test fixtures + docs/chat-archive.md (a fixture file that
uses `let` needs its `let` turned into `var` blocks first — test_chunkyaead was
backed out for exactly this reason), the EMBEDDED doc tables, the Otter structural
items (oversized files, LAYOUT/FAMILIES, roles/dead/config/state/unused), the
little-endian helpers -> Fylgia-Utils (waits on Nebel's item 2), and B3 (now
needs: nobody, D3 answered). rmGroup stays a needs: user item, unchanged.

## 2026-11-12 The open items of agents/TODO.md that needed nobody's decision

Plan (what goes where): all of it is Bifrost's own business, so all of it stays in
Bifrost. Nebel follows four changed calls when it moves its pin (its
agents/TODO.md lists the call sites).

```text
  what was wrong                                      where it is fixed
  --------------------------------------------------  -------------------------------------
  twelve exported routines answered "" for success    they answer tuple[ok: bool, err: string]:
    (nine were listed; setListed, setAllowed and        setRelayRestriction, attachRestriction-
     setGroup sit indented inside `when`, and           Book, checkRestrictionMode, applyRestric-
     setSuperFastBrake has its signature on two          tionUpdate, setListed, setAllowed,
     lines, so repo-check never saw them)                setGroup, fromServerControl, addSuper-
                                                         FastVip, setSuperFastRestriction,
                                                         setSuperFastBrake, openAmeHelloOffer
  the same byte helper written 2 to 5 times            protocols/byte_codec.nim (new, depends on
                                                         types.nim only): appendU16/32/64Le,
                                                         readU16/32/64Le, stringToBytes,
                                                         bytesToString, readText, isAllZero,
                                                         constantTimeEqual (replaces
                                                         four copies, all secret compares)
  secret rows wiped by four identical routines         clearSecretRows, ame/level0/bytes.nim
  one key-pair template in two files                   assignAmeKeypair, ame/types.nim
  host text and dual-stack code in tcp_ops and udp_ops transport/host_literal.nim (new)
  failClient and failServer (14 lines each)            tls13/session_failure.nim (new):
                                                         failTls13Handshake
  test_otter_catalog.nim is not a test                 evaluation/tests/otter_catalog.nim. It
                                                         stays below evaluation/tests/: Otter's
                                                         window walks that folder for the
                                                         `otterUiTest` marker, so the TODO's
                                                         "evaluation/otter_catalog.nim" would
                                                         have emptied the window
  the desktop demo typed 20 colours, two labels        tokens.css (dark + light, every UI.md 6
    twice                                                role), app.css names tokens only, the two
                                                         labels are gone, :focus-visible twins
                                                         for the :hover rules, docs/ui-plan.md,
                                                         evaluation/tests/test_ui_contrast.nim
  the page's message list grew without end             maxRows = 240 in app.js (the 240 in
                                                         app.nim only capped the unfetched events)
```

What was checked: `nimble test` ran twice; the second run came after every change except
the last three (the HTTP twin and two unused imports): exit 0, 920 checks, 0 failed.
Then test_http_protocol, test_dac_wire, test_dac_link, test_tls13_foundation,
test_tls13_socket_server and test_ui_contrast alone after those last edits: all pass.
`nimble buildWebui` builds the desktop demo. The contrast test was shown to FAIL when a
light-theme token was weakened (and the file restored). Otter's discoverOtterUiTests
finds all five catalog entries at the new file name. Both themes were rendered once in
headless Chrome with sample rows. Not looked at: the running window (nimble runWebui
was not started: it opens a window and a listener on every interface), hover and focus by
eye, Tab order, compact mode.

Decisions on the way: the single copy of the byte helpers lives in Bifrost, not in
Fylgia-Utils (Bifrost's src imports no Fylgia module, Fylgia has no readers, and its own
`ByteSeq` would make every file ambiguous); agents/TODO.md has the item. Dependencies stay
one way: byte_codec imports only types.nim.

Open (needs your decision): where to cut this repo (39 700 lines of Nim, limit 15 000)? Recommended: tls13 + http + smtp + mail go to a repo of other people's protocols, clients/ goes to an app repo (agents/TODO.md, item 2).
Open (needs your decision): should rmGroup keep believing every neighbour's claim until Nebel names its claimers? Recommended: yes for now, flip the start value in the commit that moves Nebel's pin (agents/TODO.md, item 3).

## 2026-11-12 Hardening pass over the three relays, the restriction modes and the dump

Plan (what goes where): everything below is "what two machines must decide the
same way" or a limit on memory a stranger can spend, so all of it stays in
Bifrost. Nebel only has to follow two changed calls when it moves its pin
(written into Nebel's agents/TODO.md).

```text
  what was wrong                                       where it is fixed
  ---------------------------------------------------  --------------------------------
  an IPv4 sender on a socket listening on "::" is      relay/restriction_address.nim
    written "::ffff:a.b.c.d"; an IPv4 reject rule        foldMapped, in sourceOf and in
    did not match it -> the list rejected nobody         the wire reader
  the hop byte is the sender's; 255 was believed       relay_node.handleForward cuts to
                                                         ameRouteMaxHops (16)
  blind relay: fromNas took any datagram on a          fromNas(F, source, tag, ...):
    client's socket as the NAS's                         not the NAS -> `foreign`, dropped
  blind relay: held datagrams left for the NAS's       drainBuffer addresses them when
    OLD address after it moved                           they leave
  blind relay: a VIP datagram held alone was never     tickRelaySuperFastUdp looks at
    let go by a tick                                     both boxes
  blind relay: one host could take all 512 places      cfg.maxClientsPerHost (64)
    from 512 ports
  blind relay: every datagram from a new address       reapForNewcomer: once a second
    walked the whole table
  one neighbour could make the keeper write the        restrictionUpdateGapMs (1 s) per
    book to disk on every frame                          neighbour
  the book grew one entry per identity for ever        ensureReach refuses past
                                                         restrictionMaxEntries; decodeBook
                                                         refuses counts above it
  rmGroup: any neighbour could claim any device        setRelayGroupClaimers (opt-in)
  mayReach copied a neighbour, link keys included,     reads the fields in place
    on every forward
  a return note could look alive again after the       one note per origin; age counted
    32-bit clock wrapped (49.7 days)                     back from now
  a slow-relay refusal could carry bytes behind it     decodeSlowEnvelope refuses it
  the dump remembered every stream name for ever       maxStreams (65536), forgetDumpStream
```

Looked at and left as it is, with the reason: the 8-byte route tag (online
guessing only, one frame per guess), the same payload bytes on every link of
the fast relay (documented price, docs/routing.md 8), "routers are believed
about origins" (documented; mark only routers you run), the blind relay
following home on a plain reply (the caller's switch in Nebel, now said in
`noteNasSeen`'s comment).

Tests added: test_relay_super_fast_udp (4), test_relay_restriction (5),
test_restriction_address (1), test_dump (1), test_relay_fast_extra_frame (1),
test_relay_slow_extract_encrypt (1 check).


## 2026-11-11 Review pass

- smtp/level1/client: hostname, sender and every recipient are checked when the
  client is made; a bad one ends the delivery before a byte is sent (5.1.3).
  test_smtp "an address that could carry a command never reaches the wire".
- examples/dump_buffer.nim.


## 2026-11-09 Bifrost side built

- src/protocols/dump/ + relay/relay_dump.nim: offer, grab, settle, give back
  (docs/dump.md). test_dump (13).
- Open door: initAmeOpenDoorAuthentication, verifyUnknownPeerIdentity,
  ameIdentityKeyId; AmePeerTrustResult.peerKeys. test_ame_open_door (4).
- archive/: level0/body (the six message kinds), level2/openings (CAO1, CAA1,
  CAR1), letters (sealed to a prekey, nobody online), members (signatures for
  groups), files (chunks and manifest), login (auth hash, decoy settings).
  test_archive_contact (21). docs/chat-archive.md: 4.1 now uses letters.
- Geist out of Bifrost: restriction_store.nim moves to Nebel as
  nebel/restriction_book.nim; submodule and path removed; the test goes through
  the hooks.
- smtp/ (commands, server and client state machines, no socket), mail/message
  (DKIM relaxed forms and header), mail/dns_mx (MX question and answer).
  test_smtp (20). Not in the umbrella, so programs without mail compile none.

# Progress

Commit Message: Archive lanes: sending order with reservations, reading order with gaps, device list and lane records

## 2026-11-09 PLAN: what goes where, and why (written before any code)

What was asked: Nebel must be the one tool for data transfer, storage and sync
between machines, usable by config set as relay, cloud, mail or messenger server
with end-to-end encryption. Build bottom first: Bifrost, then Geist, then Nebel.

### The three jobs

```text
  network frames
       |
  BIFROST   bytes and keys. No disk, no database.
       |    Opens frames, then keeps what arrived in the DUMP (a buffer in
       |    memory) until somebody says "that is safely on disk".
       |
  NEBEL     the translator. Wraps Geist calls, puts them in the right order,
       |    adds the calls in between, so one Nebel object can open, read and
       |    write across machines. Takes batches from the dump, says WHO is
       |    asking, hands over the KEYS. No write logic of its own.
       |
  GEIST     every read and write. Local only: no socket, no Bifrost.
            Says yes or no (permissions), checks integrity, encrypts with the
            key it was handed. Needs only Tyr (crypto) and Eir (compression, ECC).
```

The test for where a thing belongs:

```text
  must two machines compute the same bytes or keys?       -> Bifrost
  could it run on one computer with the cable pulled?     -> Geist
  does it need to know there is another end at all?       -> Nebel
```

### Who gets what

```text
Bifrost
  B1 dump layer: bounded buffer; offer, grab, settle, give back
  B2 open door: a handshake that accepts a key it has never seen and says
     which key it was (sign-up needs this)
  B3 first contact: the one-sided start, today only in a Nebel test
  B4 records still missing: chat open and accept, read pointer, message body
     kinds, file chunks, letters sealed to a public key, member signatures
  B5 Geist out of Bifrost: restriction_store.nim moves to Nebel
  B6 SMTP as bytes: command parser, state machines, no socket

Geist
  G1 boxes: the four modes, item numbers, versions, limits, expiry move here
     from Nebel. One append-only log per box, so a number and its item are
     one write and cannot disagree after a crash.
  G2 permissions: who may do what is decided here, from lists inside the store.
     The blind store and Nebel's grant table fold into this.
  G3 accounts: public keys, login check, per-account limits
  G4 streaming sidecars: large values no longer held whole in memory
  G5 folder scan: which files changed, without any network
  G6 presets are built into the program, so one started elsewhere still knows them

Nebel
  N1 translator: dump -> Geist calls -> settle; every write from the network
  N2 wrappers: the same object for a box on this machine or on another
  N3 door: register, login, link becomes the account
  N4 client and CLI: two people chat through a server
  N5 files: cloud preset, chunks, folder sync
  N6 limits: request rate, in front of Geist's own limits
  N7 second server: copies of the logs, delivery to alice@other-server
  N8 mail gateway: SMTP in and out, relay and cloud presets
  fixes: pushes per link (two devices), watchers re-read only when a box changed,
  expiry actually runs
```

### Why these lines

- A box write used to be two separate saves in Nebel (the item, then the counter).
  A crash between them reused a number and a reader lost a message. One log in
  Geist makes that impossible instead of unlikely.
- Who-may lists hold account ids, not machine-local names. A name means something
  only on the machine that pinned it; an account id means the same everywhere,
  which a second server needs.
- The dump gives each message up only after Geist confirms the write. A crash
  between the two means the message is written twice at worst, never lost, and
  a write with the same stream and number is recognised and skipped.
- Sealing for users happens on their device, so a server's Geist holds sealed
  bytes it cannot open. The keys Nebel hands to Geist are for data at rest that
  the machine itself is allowed to read.

Dropped from the earlier idea: replacing Geist's disk access with network places.
Nebel now calls Geist the normal way, so Geist needs no change for that.


- src/protocols/archive/: types, level0/records (byte layouts), level1/keys
  (Argon2id login, auth + wrap key, master/sub keys, space secret from the
  FOMKE tight key, epoch key), level1/sealed (one frame for every stored
  secret, suite pinned by version), level1/log (one record per message,
  stored once), level2/account (master key record, space entries).
- ame/level2/liveness.nim: ping/pong, close a quiet link and erase its keys.
- archive/level2/lanes.nim: nextArchiveSend (position + the 19-byte state to
  save first), resumeArchiveSendLane, noteArchiveRead (in order, gap, late,
  duplicate), archiveHeldBack, lane lists, archiveLaneOwner. level2/devices.nim:
  device list and lane records. No disk anywhere; Nebel keeps the bytes.
- Tests: test_archive (27), test_ame_liveness (8).


## 2026-11-06 Archive crypto and liveness (Bifrost side of the boxes)

- Split decided with the user: Bifrost = crypto and wire only; Nebel =
  boxes (vault, posting boxes, shared stores), access rules, sync intervals,
  the server keeping links open; Geist = storage underneath.
- The messages of an archived chat do NOT use FOMKE: they are log records
  under an epoch key from the space secret. So Nebel's planned "FOMKE with N
  lanes" (account_cloud.md 7.3a) is not needed for archived chats.
- Open: NFKC is the client's job (no Unicode tables here); README playbook.

## 2026-11-06 Chat archive draft

- Features to implement: src/protocols/chat/ (records level 0, derivation and
  sealing through tier_aead level 1, flows level 2), tests, and the open
  decisions in section 7 of the draft.
- Lanes: random u32 per chat plus a CAL1 per own lane in the vault. The old
  derivation from UAK lost every own lane after a full key change, and a
  removed device lost its lanes (CAD1 now marks, never deletes).
- Keys: password + userId + userSalt -> Argon2id -> KEK -> opens CAK1 -> DMK
  (random) -> UAK. A password change reseals one record.
- Open: does the AME handshake tolerate hours between AMC2 and AMF2 through a
  posting box (cookie lifetime, timeouts)? Not tried.

## 2026-11-01 Control link: several forwarders

- tickSuperFastControl(C, forwarded, brake, server, nowMs): a program that runs
  several routes passes the total datagrams of all and the strongest operator
  level; the one-forwarder form calls it. A total that goes down (a route
  closed) counts as no load for that second instead of wrapping around.


## 2026-11-01 Admin words

- dmkAdmin (0x0B) / dmkAdminReply (0x0C): carriers only. The body is opaque; the
  application defines the commands and the rights (Nebel: forwarder management).
- super_fast_control: `openFromServer` hands back any opened control frame (stance
  still read on the way), `sealToServer` seals a reply. Keepalive at level 0 is
  15 s (was 30 s) so home's answers prove it is alive often enough to replace the
  plain ping.
- Tests: 3 new in test_super_fast_control; test_ame_dac_relay counts 13/12.

## 2026-11-01 VIP places, control link keepalive

- relaySuperFastUDP: `addSuperFastVip` (fixed list, `vipSlots`; port 0 = any port).
  Only while congested (brake on, table full, NAS away): VIP is exempt from the
  cap, takes the quietest ordinary place when the table is full, and waits in a
  box of its own that leaves first. The NAS is always first (answers never
  braked). Idle cost: none measurable; congested: ~10-45 ns.
- super_fast_control: keepalive at level 0 (`controlKeepaliveMs` 30 s), the
  server answers every order with its stance, `controlSilent` after 90 s;
  `fromServerControl` takes a clock.
- Tests: test_relay_super_fast_vip (8), test_super_fast_control (9).

## 2026-11-01 Overflow ring, hooks for the book, relay forwarding benchmark

- relay/overflow_ring.nim: fixed-width ring, width set once, oldest out when
  full. relaySuperFastUDP uses it for the "NAS away" box (width =
  bufferDatagrams); RelayNode has one for frames past a per-turn budget
  (`overflowSlots`, `setRelayBudget`, `tickRelayOverflow`).
- relay_node no longer imports restriction_store (and so no Geist):
  `attachRestrictionBook(R, load, save)` takes hooks; `attachGeistBook(R, dir)`
  in restriction_store.nim is the ready pair. Needed so a router can be built
  with no database (Nebel `checkHop`).
- bench: evaluation/benchmarks/bench_relay_forward.nim (`nimble benchRelay`),
  numbers in docs/benchmarks.md: forwarder ~75-115 ns, extra-frame ~0.8-4.6 us
  (100 B - 8 kB), frames prebuilt, no sockets.
- Tests: test_relay_overflow (7).


## 2026-11-01 DAC brake, super-fast brake, shared ports

Decisions, as the operator gave them:

- One controlling point: only a RELAY may order a slow-down (dmkBrake 0x09,
  one byte, level 0..3, 00 = go ham, 11 = full brakes). A neighbour cannot
  order a relay or another neighbour.
- A non-relay may refuse: `relayForceRequest` (default true, in
  configs/default.toml and BifrostConfig). A refusing side announces it once at
  the start with dmkBrakeStance 0x0A [0]; the relay keeps the bit on the
  neighbour (RelayNeighbour.brake, bit 5) and stops ordering it.
- relaySuperFastUDP: it opens no client frame, so it tells its ONE server over a
  control link (relay/super_fast_control.nim, one session, tag-0 socket); the
  server (`setAmeDacBrakeSource`) slows its own sends and tells every client.
  A client marks its server `peerIsRelay = true` (= speaks for a relay). The
  hard cap (`setSuperFastBrake`, datagrams per second) stays as a backstop.
  Cost: the forwarder holds ONE key, for control frames only.
- Several super-fast forwarders on one machine: `bindUdpShared` /
  `openDacListenerShared` (SO_REUSEPORT, Linux), warning when the port was
  taken. `udpPortInUse` probes beforehand.

My own additions (not asked for, please check):

- An order is a LEASE: it lapses after 30 s unless repeated (relay repeats every
  10 s via `tickRelayBrakes`), so a lost "back to 00" cannot leave a link slow.
- A refused order from a relay makes the client repeat its stance, so a lost
  stance heals itself.
- The brake changes: wait before each datagram (+0/4/16/64 ms) and the chunk
  size of the NEXT package (100/75/50/25 %, floor 128 B). The numbers are
  constants in dac/level0/brake.nim. Chosen by me; adjust if wanted.
- `applyRelayLoad` / `dacBrakeForLoad` map how full the relay is to a level
  (50/75/90 %). Nothing calls it by itself: the relay decides when.

Files:

- new: dac/level0/brake.nim, relay/relay_brake.nim, relay/super_fast_control.nim
- changed: dac/types.nim (2 kinds), dac/level3/link.nim (state, feed, tick,
  delay, chunk size), ame/level3/dac_relay.nim (relayForceRequest, peerIsRelay),
  relay/relay_node.nim (2 neighbour fields), fast_extra_frame.nim and
  slow_extract_encrypt.nim (route DAC control to feedRelayBrake),
  relay/super_fast_udp.nim (brake), transport/udp_ops.nim and
  dac/level0/transport.nim (shared bind), config.nim, configs/default.toml.
- tests: test_dac_brake (16), test_relay_super_fast_brake (6),
  test_super_fast_control (7), test_udp_shared_port (4); test_ame_dac_relay
  count updated.

Verified (compiled and run): the three new suites; dac wire/link/table/giveup/
path adaptation/defaults/scramble; ame dac relay; fast/slow/super-fast relay and
restriction suites; public surface; wire fuzz; attack surface; config; build
flags; -d:bifrostDac=off compiles the relay test.

Not done / open questions:

- Nebel's forwarder (Nebel-DecentralizedDB/src/nebel/forward.nim) still binds
  with the plain listener. Several forwarders on one port need it to call
  `openDacListenerShared`, and a command to set the brake. Not touched: other repo.
- A relay's own slow-down of a neighbour that refuses (e.g. dropping its excess)
  is not built; the relay only learns the bit.
- relaySlowExtractEncrypt neighbours over TCP (acrTcp) get no brake: DAC control
  frames are datagram-only.
- The forwarder's caller still has to route tag-0 replies to `fromServerControl` and
  run the handshake with the server (Nebel does neither yet).
- Mirroring one client to two servers is not built (see the answer given in chat:
  a shared port splits clients, it does not copy).
- Windows shared port has no per-client split (system decides); untested here.

Commit Message: Restriction: compact addresses, group object, allowed lists, rate-limited answers

## 2026-10-29 Restriction modes, per relay

Two axes, kept apart (docs/restriction.md):

- relay mode, how a frame is carried: relaySuperFastUDP, relayFastExtraFrame,
  relaySlowExtractEncrypt (unchanged).
- restriction mode, who may pass to whom: rmOpen (default), rmGroup, rmListed,
  rmAllowed. The profile mode is gone (no enum, no predefined sets).

Design, as the operator asked for it:

- Addresses are compact: SourceAddr = family + packed IPv4 (4 bytes) or IPv6
  (16 bytes) + port. family 0 is "any host". Text is parsed once, when a
  neighbour joins (restriction_address.nim); a hostname neighbour is refused.
- rmGroup is ONE object: members, endpoints, and links (member index,
  endpoint index). A member talks to an endpoint over a link only.
- rmListed: accept and reject lists per connection (reject wins).
- rmAllowed: per connection, the list of senders allowed to reach IT. Empty =
  nobody reaches it; its own outbound stays unrestricted.
- Restriction is checked at every hop, against the neighbour the frame goes to.
- Answers: the first restricted frame from a neighbour gets arrNoRoute (the same
  answer as a missing route); further ones within `restrictionAnswerMs`
  (default 1000) are dropped silently. 0 never answers. Set per relay.
- relaySuperFastUDP: operator-set restriction (`setSuperFastRestriction`):
  rmOpen, rmListed, rmAllowed on client addresses, checked before a client takes
  a slot. Group is refused there. Refusals are silent: no reply format exists.

Files:

- restriction_address.nim (new): IPv4/IPv6 text, SourceAddr, sourceMatches.
- restriction_types.nim: modes, SourceRules, ReachEntry, GroupBook, RestrictionBook.
- restriction_group.nim, restriction_listed.nim, restriction_allowed.nim: one
  module per mode, each behind a `when`. restriction_profile.nim removed.
- restriction_filter.nim (new): filterAllows, the list dispatch shared by the
  relay and the super-fast relay (no AME imports).
- restriction.nim: restrictionAllows, the kind 0x17 codec (listed, allowed,
  group, acknowledgement), the book codec (encodeBook returns ok/err).
- restriction_store.nim: the book is saved and read through Geist, one row.
- relay_node.nim: RelayNeighbour.source and answer clock; passOn check and the
  gap-limited answer; setRestrictionAnswerMs; setRelayRestriction; book load/save.
- super_fast_udp.nim: restriction, filter, restricted counter, clientMayReach.
- Build define: `-d:bifrostRestriction=all|group|listed|allowed` (comma list).

Verified (compiled and run, each build):

- test_restriction_address: 11 checks, all builds.
- test_relay_restriction (fast relay, codec, every mode, answer gap, saved book):
  13 checks in all, 10 in listed, 18 in group,allowed.
- test_relay_slow_restriction (relaySlowExtractEncrypt): 4 checks in all;
  the refusal is opened on the phone's side and reads arrNoRoute.
- test_relay_super_fast_restriction: 5 checks in all, 3 in group.
- Existing relay tests: see the run noted below.

Not done / open questions:

- relaySuperFastUDP refusals are silent. A client cannot be answered without a
  new reply format on the wire. Asked the operator; not decided.
- Nebel does not set a mode, an answer interval, or a book folder yet, and has
  no command to send a restriction. Its relay daemons still run as before.
- Per-datagram address parsing in the super-fast relay runs only while a
  restriction is set. Not measured against the fast path.

Commit Message: Three relays: relaySuperFastUDP, relayFastExtraFrame, relaySlowExtractEncrypt

## 2026-10-21 Three relays, one neighbour shape, optional inbox

- Renamed and regrouped under src/protocols/relay/:
    relaySuperFastUDP        super_fast_udp.nim   (was relay/udp_forward.nim,
                                                  UdpForwarder -> RelaySuperFastUdp)
    relayFastExtraFrame      fast_extra_frame.nim (was ame/level3/router.nim,
                                                  AmeRouter -> RelayFastExtraFrame)
    relaySlowExtractEncrypt  slow_extract_encrypt.nim + slow_envelope.nim (NEW)
  The shared part (neighbours, directory, permission, return notes, the way
  onward) is relay_node.nim: RelayNode, with both keyed relays as
  `object of RelayNode`; `kind` picks how frames are opened and sealed.
- RelayNeighbour (was AmeRoutePeer) now holds the neighbour's ADDRESS
  (IP + port). An address -> slot table lets a relay be fed with the
  sender's address (address -> neighbour -> link keys); every RelaySend
  names the address to send to. One address holds one neighbour.
  Asked by the user: the UDP forwarder needs no such mapping (no keys).
- One feed call per relay: directory questions (AME kind 0x14) are told
  apart inside feedRelayFastExtraFrame / feedRelaySlowExtractEncrypt.
- relaySlowExtractEncrypt: whole AME data frame opened per link, 22-byte
  RSE envelope inside, optional `inspect` (sees identity + payload, may
  rewrite or refuse with arrNoRoute). Only the slow kind accepts one.
- AME inbox modes (session.nim, `setAmeInbox`): n > 0 reserved slots
  (default 64, ~8 KB), 0 = `ameInboxGrowing`, -1 = `ameNoInbox`. Relay
  neighbours keep none: a neighbour went from ~11.5 KB to ~3.5 KB.
  Measured before: 8,080 of a link's 8,880 heap bytes were the EMPTY inbox.
- `hash(TransportAddress)` moved from the forwarder to transport/types.nim.
- Tests: test_relay_fast_extra_frame (34), test_relay_slow_extract_encrypt
  (10), test_relay_super_fast_udp (14), inbox modes in test_ame_session;
  shared fixtures in evaluation/tests/relay_fixtures.nim. Examples:
  `nimble exampleRelayFast`, `nimble exampleRelaySlow` (was exampleRouter).
- Geist is NOT updated: it pins an older Bifrost and keeps working; its
  geist-forwardd uses the old UdpForwarder name until the pin moves.

Last problem: the inbox was believed fixed-size; `CircSeq.push` grows it,
so every queuing mode grows without a ceiling while nobody calls `recv`.
Not changed (a hard cap would drop packets whose keys are already spent);
written into the README issue playbook. Also open: a client whose NAT
hands it a new port is a stranger to the relay until it re-handshakes.


## 2026-10-20 Names: EK and SK

- NK -> EK (epoch key), CS -> SK (session key). Labels FOMKE-EPOCH-KEY-v1
  and FOMKE-SESSION-KEY-v1. AME API: withAmeNextSecret -> withAmeSessionKey,
  ameNextHandshakeSecret -> ameSessionKey, usesNextSecret -> usesSessionKey,
  nextSecretRequired -> sessionKeyRequired; FOMKE fomkeHandshakeSecret ->
  fomkeSessionKey. Error texts say "session key". Geist uses none of these.
- Asked whether EK and SK are the same: same JOB (carry secret forward),
  kept apart on purpose -- SK is STORED by the program (often on disk) and
  can be exported mid-epoch, EK never leaves one call; EK = SK would put
  one of the rotation's two inputs in a file. Written down in README,
  FOMKE, "Why EK and SK are two keys, not one".
- Generic "session keys" (keys of a live session) now say "traffic keys",
  so "session key" only ever means SK.
- README, "The session key": SK is bound to the PSK name (not a public key),
  rotates every session, a copy or an old backup is refused ("client hello
  did not open under the shared secret"), several devices need one PSK
  name each.

## 2026-10-20 FOMKE: tight key, and lanes that recover from a wide gap

- Asked: a FOMKE lane stuck behind a loss burst wider than the reorder
  window had no way back (index IS sent; a gap that wide is refused before
  the tag, so nothing ever advanced). Only a new session fixed it.
- Epoch split is now [ LK1 | LK2 | TK ]: the 32 bytes that were NS became
  the tight key TK. Nothing uses TK directly; children are derived only
  when needed, under their own labels, and erased after use
  (`deriveFomkeTightChild` in chain_send.nim):
    EK  "FOMKE-EPOCH-KEY-v1"       feeds the KEM rotation (was raw NS)
    JK  "FOMKE-JUMP-KEY-v1" + lane + jump number, proves one jump
    SK  "FOMKE-SESSION-KEY-v1"     carried into the next AM1P handshake
- Jump (fomke/level1/jump.nim): sender proves "next index on my lane is X"
  with BLAKE3-keyed under JK(epoch, lane, j). Receiver checks it in one
  derivation, steps the lane to X, drops that lane's held keys. j only goes
  up (`sendJumps` / `recvJumps`, reset per epoch), so a used JK is never
  used again and a replayed jump is refused; a lost one costs nothing.
- AME (level2/lane_jump.nim): kind 0x15 JumpAsk (FOMKE-sealed on the stuck
  side's OWN lane), 0x16 Jump (JK-proved, AME header bound into the tag).
  `ameSessionBehind` is a hint from `FomkeOpenResult.behind`.
- `fomkeMaxJump` (config, default 4096, 1..1048576). Measured: 4096
  positions ~148 ms, ~36 us per step (x86-64, release); sealing a jump 11 us.
- Wire/state breaks on purpose: epoch label FOMKE-EPOCH-KEYS-v3 -> v4,
  state codec version 4 -> 5 (counters sit just before the pending flag
  so a flipped last byte still fails to decode -- a test pins that).
- Verification: test_fomke_jump (12), full `nimble test`.

## 2026-10-20 Multi-hop routing for Geist: sealed address, end-to-end payload

- First version (629b81d) sealed whole route messages per link inside FOMKE,
  so every router read the payload. Reworked the same day on request:
- Outer "ART" route frame (ame/level2/route_wire.nim), NOT a FOMKE frame:
  18-byte clear header (kind, hops/reason, link session id, link route
  counter) + target/origin ids sealed in ONE Gimli block with an 8-byte tag
  + the payload passed byte for byte. Nonce = the clear header (incl.
  payload length), key = per-epoch per-direction route key on the link
  session (derived beside the header key in `refreshAmeFrameKeys`).
- Replay: per-link `nextRouteCounter` + 64-frame `routeReplay` window,
  moved only after the tag checks. A replay stops at the first router.
- The payload is the sender's end-to-end AM1S/AM1P handshake with the
  target, then that session's frames. Routers hold no key for it.
- Directory question ("whom may I reach?") is an ordinary AME frame, kind
  0x14, FOMKE-sealed on the link (ame/level2/route_directory.nim).
- Every node is an AmeRouter with `selfId`: target == selfId -> delivered;
  else re-seal the address for the next link (ame/level3/router.nim).
- Magic is "ART", not "AMR": AMR2 is already the hello-retry record.
- Exported from seal_open: requireAmeMaySend, acceptsSessionId,
  replayAccept (needed by route_wire).
- Verification: test_ame_router 29 checks, incl. a real AM1P handshake and
  session frame through two routers; `nimble exampleRouter`.

## 2026-10-19 Large handshakes for Geist device deployment

- Added handshake_package.nim: native DAC manifest/chunk/parity messages in
  AME kind 0x13, bound to address/session/step. No carrier or authentication
  fallback. Allocation limits: 16 records, 512 KiB each, 20-second inactivity.
- The recovery combination with FrodoKEM-1344, HQC-5 and all four Geist
  signatures exceeded the UDP datagram limit. It now crosses MTU-sized
  datagrams; tested through Geist's public APIs over real loopback sockets.
- Narrow Eir imports to RLE and Reed-Solomon. Importing the entire video
  codec aggregator broke Android ARM64 builds at an unrelated SIMD symbol.
- Tyr submodule updated to ab76527, matching Tyr main and nightly.
- Verification: 7 package checks; existing PSK modes (13), handshake/package
  (33), session (50); Geist's dual-factor recovery integration and 621 checks.
- New API and exact wire shape: docs/handshake-packages.md.

Features (Planned):
- Geist: wire `AmeRouter` into geist-routed (or a new daemon): read route
  targets from router.toml, admit each link handshake's session with the
  pin name as identity; `isAmeRouteFrame` datagrams -> `feedAmeRouteFrame`,
  AME kind 0x14 -> `feedAmeRouteAsk`; drive the end-to-end handshake with
  the target through `sealAmeRouteForward`.
- Routers could fetch each other's directories (an ask between router
  peers) instead of every remote target being written with `via`.
- The DAC relay could send `sealAmeJumpAsk` on its own when a session
  reports `ameSessionBehind`, rate-limited; today the caller does it.
- Optional per-hop payload masking for ART frames (Gimli keystream over
  the payload, ~1 permutation per 16 bytes) so a watcher of both sides of
  a router cannot match frames by content. Off by design for now.
- Otter still lists 6 fields as written and never read (AmeSession.
  lastExchangeDenial, DacGroupRepairReport.err, Tls13ClientOutput.closed,
  Tls13ControlledResult.clientState/serverState/err). Each is a result for
  the caller and is read only inside `test "..."` blocks, which Otter does
  not see as routines. Not dead; left as they are.
- Pinned layouts are hex (`ameLayoutHex`). Readable lists of slot names in
  the preset ([runtime.ame] kems = ["lightsaber", "x25519"] ...) would
  spare the decoding comments; needs the runtime parser to read lists.
- Otter reads `defaultBifrostConfig` (returns the compiled-in preset
  constant) as a placeholder. It is finished; the heuristic misfires.
- Kyber has the same fixed-size buffers Saber had (Kyber768 row in the
  README lowmem table: 45 KB stack). A `-d:kyberMaxRank` in Tyr, like
  `-d:saberMaxRank`, would bring it close to LightSaber.
- The lowmem numbers come from x86-64 Linux with glibc; an MCU build
  (newlib, Cortex-M) is not measured yet.
- DAC rework (asked for, not started). DAC today is a self-diagnosing
  parameter setter living inside the data path. Wanted: DAC as its own,
  separate thing focused on MESSAGE MANAGEMENT, with its own channel -- a set
  of parallel AME lanes -- over which it sends problem and congestion notices
  for high-throughput links, instead of riding the data frames. AME and FOMKE
  are the base it has to sit on; nothing in them should need to know DAC's
  vocabulary.
- Split `fomke/level1/chain.nim` into the ratchet (seal/open/reorder) and the
  epoch upgrade (prepare/confirm/cancel). Otter lists three "APART" groups
  there; they are the two halves of that file.
- Replay guard for the sealed AM1P hello: a timestamp or counter inside the
  sealed offer. A replayed hello gains an attacker no keys (the answer uses a
  fresh KEM), but it still costs the responder one KEM encapsulation. The
  cookie limits that to addresses that can receive; a counter would stop it.
- `nim-check.sh` (Otter-RepoEvaluation) flags the continuation line of a
  multi-line `var` default -- `answer: tuple[...] = (` then `reply: ...` --
  as "var without a default value". False positive, 10+ sites in this repo.
- Otter's whole-tree scan walks `.android-sdk/` although `.gitignore` lists
  it: 470 "secrets" and 2400 "embedded code" findings come from there.
- 83 triple-nesting sites remain, all at depth 3 (a loop plus two tests).
  Every site deeper than that is gone. Mostly BFX2, the HTTP request parser
  and the CHUNKYAEAD worker pool.
- 32 routine families Otter reads as one routine with a knob: the five
  `initAme*Algorithms`, the five `carriers` frame wrappers, the four
  `requireAme*Built` guards, the three hash entry points. These want
  generics rather than the data table the DAC presets took.
- The biggest single family is the five `sealAme{Tcp,Dac}Frame` /
  `{begin,answer,finish,confirm}Ame{Tcp,Dac}ExchangeFrame` pairs in
  `ame/level2/session.nim` -- 63 lines, and the pairs differ ONLY in
  `acrTcp` vs `acrDac`. It is left alone on purpose: `level2/carriers.nim`
  already dispatches over exactly those pairs, so collapsing them makes its
  five wrappers trivial too, and the `when acrX in ameCarriersBuilt` guards
  live in that wrapper layer. Doing it properly means moving
  `ameCarriersBuilt` down to a level0 module so `session.nim` can guard
  directly and the wrapper layer can go -- about 98 lines across both
  families, but it touches the slim-build facade that `testDacFlag` and
  `testMinimalAme` pin by compile-failure probe. Worth doing; not worth
  doing halfway.
- Three families Otter lists are better left as they are, so they will keep
  showing up: `outbound`/`inboundAmeDirection` plus `fomkeRoleFor` (the
  third returns a different type, and merging the other two swaps two named
  calls for one bool flag), the three `init*TransportDescriptor`
  configurators (merging invents a public enum to save five lines), and the
  three `httpConnection*` predicates (one line each already).
- 4 oversized files: `http/level1/request_parser.nim`, `bfx2/reader.nim`,
  `tools/run_tls13_openssl_interop.nim`, `tools/generate_bfx2_vectors.nim`.
- 21 unused public routines, and none of them are deletable as they stand:

    6  converters (`toAmeKemAlgorithms` and siblings). Nim calls these
       implicitly, so no tool that looks for call sites can see them.
       Deleting one breaks every `AmeKemAlgorithms = [...]` literal.
    5  accessors reached by method-call syntax (`pending`, `inboxCapacity`,
       `info`, `start`, `connectAmeDacClient`) that the tool misses.
    5  the TLS socket server front end. Complete, and needs a loopback
       socket test rather than a unit test.
    5  `relayAsyncStreams`, `pinLocalhostDacPeer`, `sweepDacRepair`,
       `ameDacSendDelayMs`, `encodeTls13ServerKeyUpdate` -- real features
       wanting a socket or a built-up link to exercise.

Features (Done):
- HTTP smuggling hole closed (2026-10-08): `resolveBodyFraming` refused a
  Content-Length on GET but still read a chunked body there. Now
  Transfer-Encoding follows the same rule (httpMethodAllowsBody); found by
  Torii's hostile-request tests. Regression test in test_http_protocol.nim.
- Change requests (2026-09-24). Wire format changed; old and new builds do
  not talk to each other.
  * Every layout list is kept in wire-id order (sortedByWireId in the
    init*Algorithms builders); decoders refuse out-of-order bytes. Bit n =
    n-th algorithm in wire-id order; KEM secrets reach FOMKE in that order.
    Repeated algorithms stay independent instances with their own keys.
  * Hello: a client layout that FITS INSIDE an offered one is accepted
    (ameLayoutFitsInside) and the session runs the client's layout.
  * Either side may request any selection; the tier path only schedules
    automatic steps. Guard: runtime `ameMinPqKems` (default 0), applied to
    hello, own requests and incoming requests.
  * New frame ExchangeDeny (0x12): a refused request is answered, the
    requester stays on its old algorithms. The requester sends nothing
    while its request is out; a responder that replied sends nothing until
    epoch-ready (requireAmeMaySend).
  * XHKDF branches switch with ciphers/MACs at the confirmation
    (fomkeKdfFor) -- recomputed from the target tier, no checkpoint change.
  * API by name: ameSelection, ameChangeRequest, ameRekeyRequest. The wire
    keeps position bits: ids alone could not address one of two identical
    instances.
  * The TCP/DAC exchange-frame pairs are one body each with a carrier
    parameter; the public names are one-line wrappers.
  * Tests: test_ame_change_requests (9), plus updated handshake/session
    tests for the new rules.
- configs/ is the one source (2026-09-23). default.toml: [project] (read by
  the .nimble and nix), every build switch with every accepted word, and
  [runtime] (the old root config.toml, now deleted). Presets iot, iot-min,
  server. `nim c -d:preset=iot`; nimble tasks forward it.
  * defaultBifrostConfig() = the presets' [runtime], parsed while compiling.
    The runtime parser reads preset files and plain /etc files alike.
  * A layout pinned in [runtime.ame] always gets its algorithms: missing
    slots are compiled with a warning (error under -d:bifrostStrictConfig);
    preset_layout.nim, test_ame_preset_layout, nimble testPresetLayout.
  * bifrostKems / bifrostSigs take single slots (lightsaber, mceliece6688,
    falcon512 ...) as well as families. config.nims derives Tyr's
    -d:saberMaxRank from the chosen Saber slots, so presets no longer set it.
  * initAmeSession now takes its inbox capacity and peerTrustRequired
    defaults from the active config (they were hard-coded before).
  * nix: module option `preset` (the files in configs/), /etc file = the
    preset's [runtime] + settings; package built with -d:preset.
- Tiny-device builds (2026-09-23). Measured with `nimble benchLowMem`
  (table in README "Tiny devices"): AM1P+S with LightSaber + X25519 +
  Ed25519 runs in about 66 KB RAM, AM1P with X25519 in 41 KB.
  * `-d:bifrostHandshakes=am1a,am1s,am1p,am1ps` -- any list of AM1 modes.
  * Tyr `-d:saberMaxRank=2|3|4`, honoured by `ameKemBuilt` and the defaults.
  * Tyr `-d:tyrSimd=scalar|native|sse2|avx2|aesni|neon`, from the shared
    `Tyr-Crypto/tyr_simd.nims` that config.nims includes. Bifrost default:
    scalar. A bare `-d:avx2` now gets its C flag automatically.
  * GB3HKDF -> XHKDF: branches (BLAKE3 / SHAKE256 / Gimli) are a one-byte
    mask from the layout's active KDF slots. Default mask 0x05 derives the
    old GB3HKDF bytes exactly (pinned in test_xhkdf). FOMKE checkpoint
    format is now version 4 (adds the mask byte); version 3 is refused.
- Key schedule reworked (FOMKE): no root key. ONE XHKDF call over every KEM
  secret (ISS) + transcript is cut into [LK1 64 | LK2 64 | NS 32]. The next
  secret (NS) is never used for a message; a rotation derives
  [LK1'|LK2'|NS'|confirm key] from NS + the fresh KEM secrets. The live lane
  keys are no longer an input to the next epoch. NS is in the checkpoint
  format (FSR version 3).
- Authentication modes renamed to the drawing's names: AM1C -> AM1A,
  AM1M -> AM1P (AM1S unchanged); `atmPskMac` -> `atmPreSharedKey`. New mode
  AM1P+S (`atmPreSharedPinned`, `initAmePskPinnedAuthentication`): shared
  secret AND pinned signature key, both required, rotations signed.
- Pre-shared hello sealed: in AM1P / AM1P+S the KEM public keys travel
  sealed under XHKDF(psk ‖ next secret?, 32-byte random salt, clear hello)
  with the session's own cipher and MAC masks. Handshake wire version 2
  (records AMC2/AMR2/AMS2/AMF2).
- Next secret carried across sessions: `ameNextHandshakeSecret(session)` ->
  `withAmeNextSecret(auth, kept, required)`. Keys the hello seal, both
  proofs and the binder. Flag in the clear, under the seal's tag; responder
  policy table in `nextSecretPolicyError`.
- `acceptAmeHandshake` no longer takes an authentication: it uses the one
  `answerAmeHandshake` matched to the hello (stored in the server state).
- `beginAmeHandshake(..., a = auth)` replaces `mode = ...`.
- `fomkeReorderCeiling` in config.toml (4..4096, default 64) now reaches
  every session; checkpoint decode caps held keys by the ceiling, not the
  moving window (it refused valid states before).
- handshake split: `handshake_hello.nim` (steps 1-2),
  `handshake_authentication.nim` (modes + AmeAuthentication). Two Otter seams
  gone.
- `deriveAmeKey` / `deriveKdfLayer` now erase their per-slot layer and seed
  buffers (key material was left behind).
- `examples/fomke_ame_chain.nim` compiles again (it predated the layout
  argument of `applyAmeExchange`).
- Mask use checked: cipher mask -> keystreams only, MAC mask -> the ONE tag
  per frame (over ciphertext + AME header as AAD), hash mask -> transcript /
  stack hashing only, never a tag. Written up in README "Which mask does
  which job".
- A KEM slot holds everything it has ever agreed, not the last thing it
  agreed. `stackAmeSecret` folds the fresh shared secret into the slot's
  accumulated stack -- previous hashed, then hashed together with the new KEM
  output -- so recovering ONE exchange is no longer enough to read the epoch it
  belongs to. Each rotation adds a term and none ever removes one. Forward
  secrecy is unchanged: the old stack is erased as the new one is built and the
  new one is a one-way image of it.
- The provisioned AM1M secret reaches the key schedule. It used to prove who
  was speaking and go nowhere near a traffic key, so a broken KEM took the
  whole session and the out-of-band secret did nothing. `exchangeBinder` is
  derived from it and the finished transcript, under its own label, and mixed
  into every slot's stack on every exchange. AM1C and AM1S carry an empty
  binder -- they have no such secret, and inventing one would look like
  protection while resting on public values.
- `requestTier` re-exchanges every KEM slot the current tier already uses,
  unless told otherwise. It used to default to rekeying NOTHING, which was
  backwards: a rotation with no new KEM still changes every traffic key, so it
  looks like it did the work and did not. The expensive, honest thing happens
  when nobody says otherwise; `rekeyMask = 0` asks for the cheap one by name.
  Triggered rotations -- bytes moved, time elapsed -- do the same, for the same
  reason: the trigger firing is what says fresh key material is wanted.
- The cost is real and worth knowing before it surprises someone. An exchange
  carries a public key and a ciphertext per slot: one or two kilobytes for
  X25519, Saber, Kyber and NTRU, and HUNDREDS of kilobytes for Classic
  McEliece. A layout using McEliece re-ships that on every rotation now. The
  `rekeyMask` knob is per rotation, so a thin link can name a smaller one
  without deciding anything for the whole session.
- `ameStackDepth` reports how deep the SHALLOWEST chosen slot is, because an
  attacker picks the slot to work on. Asking for the tier already in force is
  the ordinary way to deepen without changing anything else.
- `ame/level1/secret_stack.nim` owns the whole life of those bytes -- what
  goes in (`applyAmeExchange`), what comes back out for a key to be built from
  (`buildAmeExchangeSeed`), and how deep it is. Those two used to sit in
  different files, which is how the meaning of a field can change on one side
  without the other noticing.
- A soak: `nimble soak`. Separate processes on separate loopback addresses,
  real UDP, real handshakes, induced loss, peer churn and a payload that
  carries its own name so the receiver can verify it without sharing memory
  with the sender. `docs/soak.md` is the whole story; it found three faults no
  unit test could have.
- A finished package no longer leaves its receipt asking to be sent. The ACK
  window slides over arrivals only and never past a hole -- right, and the
  window belonged to ONE package while the package ended without it. Every
  delivery repaired from parity, which is the normal case under loss, left a
  batch that asked to go out every deadline for the life of the process: ten
  sealed datagrams a second per link to a peer that had stopped listening, and
  each one refreshed `lastSeenMs` so the slot never looked quiet and was never
  reclaimed. `endDacIncoming` ends both together, with one last receipt for
  `damVerified` only -- that one carries the commit count a lost commit
  message would otherwise take with it. Same run, same settings: 2,878
  packages frozen at two minutes, to 17,159 and still climbing; 70 MB verified
  to 414 MB; 22 slots reclaimed to 319.
- FOMKE no longer dies on a lossy path. A held key whose message can no longer
  arrive is erased, the cache is capped by the ceiling rather than by the
  window that moves, and a full cache gives up its oldest key instead of
  refusing. Same run, same settings: 170 packages and everything dead after
  ten seconds -> 1,114 packages and still climbing after forty-five.
- `applyLinkStep` gives up held keys when a package ends. That is the moment
  it becomes knowable that nothing outstanding can still be useful, and the
  relay is the only thing that knows it. It also unblocks rekeying, which
  refuses to run while any skipped key is outstanding.
- `openDacListener` takes a receive-buffer size, and `setUdpReceiveBuffer`
  explains why a server needs one. The default queue is 208 KB here, which is
  generous for one conversation and small for a listener carrying forty-eight
  peers: a run lost 2,787 datagrams to socket-buffer overflow in 72 seconds,
  in BURSTS, which is the one shape of loss the ratchet cannot absorb. With 4
  MB the same run lost 2, and did a third more work.
- A DAC sender gives up. `dacSenderGaveUp` is the half of the sentence the
  receiver already spoke: rounds spent, twice the repair wait passed, nothing
  acknowledged. Without it one reply to a peer that had gone pinned a relay
  slot for the life of the process -- a soak filled all sixty-four in two
  minutes and then refused every new peer.
- AM1M works end to end on both endpoints, over the core API and the real
  TCP driver. One `AmeAuthentication` drives all three modes.
- AM1M mixes a binder from the provisioned secret into the handshake key
  schedule, and rotates epochs with a session-derived MAC key.
- A default-constructed authentication fails closed, with a test saying so.
- `discardFomkeSkipped` / `discardAmeSessionSkipped`: the way out of a
  session that can neither receive across a gap nor rekey.
- Pragmas come from the shared `Rune-Pragmas` repo; tags are strings.
- 542 of 542 evaluation routines declare a `testKind`.
- The twelve `*DacDefaults` presets are one enum plus one data table.
- `AmeSession.pathLane` is read, and the wall against link conditions
  moving a protection parameter is tested.
- Every site nested deeper than triple is gone: 26 -> 0.
- Unused public routines 47 -> 21; coverage 199 untested -> 148.
- Tests and benchmarks live under `evaluation/`.
- The FOMKE reorder window is measured, not configured, and it is what bounds
  the derive-before-you-check amplifier a forged datagram can aim at a peer.
- One retiring epoch, kept for stored packages and replaced by the next
  rotation rather than by a count of unrelated live traffic.
- Header protection: the frame counter is masked on the wire, so a relay no
  longer leaks that traffic in and traffic out are the same conversation.
- Session id rotation, three frames, changing only the wire label and no key.
- A blind UDP forwarder for the VPS: address mapping, NAS keepalive, a tiny
  overflow buffer, and no key material anywhere in it.
- The five ACK modes are real behaviour, not a table nobody read. One payload
  on one flawless wire now gets five measurably different answers.
- DacMessageKind is nine words and the loop has a branch for all but
  `dmkUnknown`. There is no list to keep in step with the enum any more.
- `ame/level2/session.nim` split in two at the obvious question: `session.nim`
  is WHAT a connection knows, `framing.nim` is WHAT one message looks like.
- The adaptive loop adapts in the right direction. A clean link stays clean;
  a lossy one walks down one step per package and settles. It used to reach
  the recovery lane in four packages on a flawless LAN.
- The receipt tells the sender what actually arrived. A flawless 34-chunk
  delivery now acknowledges all 34 in one receipt, where it used to report 14
  in six receipts and re-send parity for 20 chunks already delivered.
- A finished package reaches the caller even when its receipt cannot be
  sealed, and a send that cannot be sealed leaves the link usable.
- A fresh clone builds. `Rune-Pragmas` is a submodule, and the pinned
  `Tyr-Crypto` is at Tyr `main` 1585636, the first Tyr commit that imports
  `runePragmas` instead of the `metaPragmas` that no longer exists. Both
  verified by hiding the sibling checkouts and compiling against the
  submodules alone.

Features (In Progress):
- Nothing in Bifrost. Next: the Geist side of routing (Features Planned).

Notes:
- Last change (2026-10-16, later): Classic McEliece left AME. Its wire ids
  now carry HQC (0x05 HQC-5, 0x0A HQC-3, 0x0E HQC-1; family word `hqc`).
  Reason: 2026 Goppa-code key-recovery papers + BSI note. KEM ids are
  4-bit (15 used), so HQC could not be added beside it. A peer on an older
  build reads those ids as McEliece and cannot talk to this one.
- Last change (2026-10-16): Tyr replaced round-3 Kyber with FIPS 203 ML-KEM.
  Slots renamed (akaMlKem768/1024, family word `mlkem`, config and Android
  names). Wire ids 0x08 / 0x03 kept, but the secrets differ: a peer on an
  older build derives a different key, so the two cannot talk. Also fixed
  kems/x25519.nim and tls13/{client,server}_session.nim, broken since Tyr
  023eb5b moved secureClearBytes into
  tyr/helpers/secure_memory.
- Last problem: a GET with `Transfer-Encoding: chunked` was parsed with
  its chunks as body; a proxy ignoring GET bodies would read them as a
  second request. Fix: the body-allowed check now runs for chunked framing
  too. Worked: test_http_protocol and test_public_surface pass.
- Last big change (2026-09-25): production pass. Found by writing tests for
  public routines nobody had called:
    TLS socket driver   std `recv(n, timeout)` waits for ALL n bytes, so every
                        handshake stalled 15 s and failed -> socket_read.nim
    async relay         asyncnet `recv(n)` does the same on a buffered socket
                        (nothing forwarded until 8192 bytes), and the relay
                        only ended when one particular side left -> fixed
    async write         SafeDisconn reported a lost write as sent -> flags {}
    TLS socket driver   wrote with std send (loops forever on EPIPE) ->
                        writeAllSocket
    buildWebui          found webui, then compiled without its path
  How: new tests first (test_tls13_socket_server, test_socket_read,
  test_ame_dac_client, async relay, sweepDacRepair, ameDacSendDelayMs,
  server key update); each failed, then the fix. Worked: 647 tests pass.
- 2026-09-25, second pass: nesting 84 -> 0; routines moved beside their
  first caller (apart 69 -> 43, the rest are shared helpers); chain.nim split
  (chain_send.nim); duplicate LE helpers in dac/level0/wire_helpers.nim
  removed (body_codec.nim has them). Untested library routines 124 -> 47 after
  Otter learned the walk; the 47 are compile-time preset code, implicit calls
  (converters, operators, hash), a second overload (Otter assumes the
  first), or -d:ssl only (`nimble testTls` passes). buildAndroid and
  androidTest pass: runGradle now uses `.android-sdk/` when ANDROID_HOME
  names no SDK that exists.
- Pushed by the owner; pins moved (02adb52). A fresh clone from GitHub with
  one-level submodules and NO sibling repos passes all 647 tests, and
  `nix-build nix/package.nix` builds the library.
- Eir-CompressionAndECC relicensed to the Unlicense (ed3ba8a, local nightly).
  Pushed to Eir's main; Bifrost pins it (45155df).
- Last big change: tiny-device builds (above). Problem met: the request
  "compile Gimli once although XHKDF, AM1P and the tags all use it" needed
  no change -- Nim compiles each module once per program; verified with nm
  (one copy of every Gimli routine). The real gap was XHKDF hard-wiring
  Gimli regardless of -d:bifrostSymmetric; fixed by the branch mask.
- Last big change: the key-schedule rework above (2026-09-23).
  Problem met: `nimble test` stops at `test_bfx2_geojson` because the SIBLING
  Tyr-Crypto checkout has uncommitted edits that do not compile
  (`tyr/kems/mceliece/operations.nim:201`, `role: {sanitizer}` -- set syntax
  the pragma does not take). Not a Bifrost problem and not touched from here.
  Worked around for verification by exporting Tyr's last commit
  (`git archive HEAD`) and pointing `--path` at it: every remaining suite,
  the four slim `testMinimalAme` profiles, the DAC-flag probes and all three
  examples pass against it.
- A twenty-five minute run with every fix in: 472,051 packages verified byte
  for byte, 11.40 GB, 16.95 million datagrams, 8,993 handshakes, 7,695 slots
  reclaimed, zero mismatches, zero escaped exceptions, zero FOMKE window
  refusals. 315 packages and 7.6 MB a second of sealed, ratcheted, chunked,
  verified traffic; the same run before the socket queue was sized managed 227
  and 5.5 MB. Server memory grew 584 KB in its first interval and 32 KB in its
  last, while serving five hundred more handshakes in that last one -- a curve
  flattening, not a line rising.
- The soak reaches a part of the code nothing else did. `sweepAmeDacRelay`
  had never been called by anything before it; the reclamation rule itself
  turned out to be right, and what was wrong was that a link could stay
  active forever so the rule never got a chance to fire.
- Three things the soak found and did NOT fix, all design decisions rather
  than bugs, all written up in `docs/soak.md`:

    a peer that leaves POLITELY still costs a slot for the whole idle
      window. `releaseAmeDacPeer` frees the slot on the side that calls it and
      nothing crosses the wire, so a server sizing its table by peer count
      sizes it wrong: slots needed is live peers PLUS live peers times
      idleMs over the seconds between reconnects. 48 peers reconnecting every
      30 seconds with a 20-second idle window need 80 slots, not 48.

    a reclaimed slot is SILENT. The peer is never told, so it cannot tell
      "my session is gone" from "the path got worse", and all it can do is
      wait out its own timeout once per package. Dropping in silence is the
      right default -- replying to a datagram from an address with no session
      is a reflection vector -- but the usual answer is a stateless reset
      token, and Bifrost has none.
    one socket cannot carry both a handshake and live traffic, because
      `ameDacServerHandshake` consumes and discards whatever it is not
      waiting for. Any real server must split the ports, as the soak server
      does, or grow a demultiplexer that reads the frame kind first.
- The idle window and the client package timeout are COUPLED and nothing in
  the code says so. A sender that has spent its repair rounds goes quiet while
  still believing it is connected, so an `idleMs` shorter than that silence
  reclaims live peers. With the defaults that is roughly four seconds; the
  soak defaults to fifteen.
- `Rune-Pragmas` is now a real submodule (`submodules/Rune-Pragmas`), not
  just a sibling path. 126 of 134 files under `src/` import `runePragmas`,
  so before this the repository compiled only on a machine that happened to
  have the sibling checkout. `config.nims` picks sibling first and submodule
  second with `elif`, never both: Nim takes the LAST matching `--path`, so
  adding both would silently reverse the intended preference.
- `webui` is deliberately NOT a package requirement. Only the desktop client
  imports it; `requireWebui` checks for it inside the two tasks that need it.
- autopush now follows Proto-RepoTemplate verbatim in shape: message via
  `--file`, stale-lock refusal, `agents/PROGRESS.md` as the source. It read a
  path removed in the restructure, so every autopush had been committing
  "No specific commit message given." `captureCommand` stands in for the
  template's `captureGit` -- same job, and a second one would be a duplicate.
- Two traps worth not re-learning. Otter's "written and never read" list
  does not scan `evaluation/`, so a field a test asserts on shows up as
  dead -- `AmeSession.lastErr` nearly got deleted on the tool's word. And
  its unused-public list cannot see `converter` calls, which are implicit;
  six of the seven names still on that list are converters.
- `dacMaxBodyLenForMode` reports what the length FIELD can express, not what
  a profile will send. The super-clean preset caps itself far below it.
  Confusing the two is how a body larger than policy would look encodable.
- A session-level FOMKE skip only arises on the datagram carrier. The TCP
  carrier requires an exact sequence, so a gap there is refused outright.
- SETTLED (was an open question): the retiring-epoch grace window. Measured
  by instrumenting the guard and running every suite plus the examples:
  `retireAmeFomke` ran 22 times, the guard was entered 0 times, the old
  ratchet was used 0 times. Not a gap in the tests -- three deliberate rules
  each make the situation impossible:

    TCP   an exact sequence is required, so holding a frame back is a gap
          and is refused outright
    DAC   FOMKE refuses a KEM upgrade while a receive-side skip is
          outstanding, so a held frame BEFORE the rotation blocks it
    DAC   FOMKE refuses to seal while an upgrade is pending, so a held
          frame cannot be made AFTER the rotation message either

  So the FOMKE half is gone: `fomkeRetiring`, `fomkeRetiringFramesLeft`,
  `retireAmeFomke`, `ameRetiringGraceFrames`, `consumeRetiringGrace`, and the
  second-attempt branch in `openFrameBody`. It was the expensive half -- a
  whole `FomkeState` copy including its skipped-key cache.

  `auth.retiring` STAYS. It is reached, just not by frames: by
  `openAmeSecurePackage`, which derives keys straight from the epoch with no
  ratchet involved. A stored package has no sequence and no sender waiting to
  re-send it, so losing those keys loses the bytes.

  Its lifetime is now one rotation instead of a hundred received frames. The
  frame counter was a real bug: it measured live traffic and then erased keys
  that live traffic has nothing to do with, so a busy session destroyed a
  stored package's keys in a second while an idle one kept them for days.
  Pinned by "live traffic does not expire the retiring epoch" (150 frames,
  past the old threshold on purpose).

  STILL OPEN, one level up: one spare epoch is not a promise. A package that
  sits through TWO rotations is unopenable. A package meant to outlive its
  session needs to carry its own key material rather than rely on session
  state. Worth deciding before the relay work, since the relay is exactly the
  path that makes packages outlive sessions.
- FOMKE's `maxSkip` is now an adaptive `reorderWindow`, and the rename is the
  smaller half of the change. The window bounds two costs, not one:

    RAM  parked keys, 32 bytes each (`fomkeMessageKeyBytes`)
    CPU  a message claiming N positions ahead costs N derivations BEFORE its
         tag is checked -- one cheap forged packet in, N derivations out

  The CPU half was the real exposure and nothing bounded it but a fixed 64.
  `openDecoded` authenticates before it looks at the sequence (deliberately:
  a forged wild sequence must not push the replay window forward), so no
  cheap filter runs first.

  Now: starts at 16, widens to twice a proved jump, narrows by half after 64
  in-order messages, floor 4, ceiling 64 (`fomkeDefaultReorderCeiling`). The
  ceiling equals the OLD fixed value on purpose, so the worst case is not
  regressed while the typical case is 4x cheaper.

  The security property that makes it work: widening happens inside
  `acquireFomkeInboundKey`, which runs on the `pending` clone that
  `openFomkeMessage` keeps only once the tag verifies. A forger cannot widen
  the window they are measured by. Pinned by "a forged message cannot widen
  the reorder window".

  `FomkeState` gained `reorderWindow`/`reorderCeiling`/`orderedRun`, so the
  checkpoint format moved to `fomkeStateVersion = 2`.
- `fomkeReorderWindow(S)` is public so a transport reporting path statistics
  can read the measured depth instead of measuring it again.
  `DacPathStats.reorderDepth` is the obvious consumer: it is a wire field
  with no production caller today (`initDacPathStats` is called only from
  tests and its own decoder). Not wired up -- FOMKE must not import DAC, and
  DAC can be compiled out entirely.
- `nim-check.sh` false-positives on a `var` whose initializer WRAPS onto the
  next line: it reads the continuation as a declaration with no default. It
  fires on every edit of `session.nim` (10 sites), `test_ame_session.nim`
  (24) and others. The values are all correctly initialized. Worth fixing in
  the hook rather than reshaping correct code around it.
- The Android instrumented tests cannot be compiled here: gradle wants
  `androidx.tracing:tracing:1.1.0` and it is not in the offline cache. The
  JVM unit tests run and pass. Set `ANDROID_HOME` to the repo's
  `.android-sdk` before any gradle task.
- Header protection lives in `ame/level1/header_protection.nim` and is NOT
  optional. Both ends must produce the same mask and there is nothing to
  negotiate, so it cannot depend on a primitive `-d:bifrostSymmetric=` may
  have left out of one of the two builds. BLAKE3 is the only primitive always
  compiled, so it is the only honest choice. `blake3AmeMac` refuses to emit
  fewer than 16 bytes -- correctly, it cannot know this caller wants a mask
  and not a tag -- so 16 are drawn and 4 are used.

  Two traps to not re-learn:

    the epoch-ready frame is sealed as the FIRST frame of an epoch the
      RECEIVER has not committed to, so it is masked with a key
      `auth.current` cannot produce. `recvHeaderKey(S, useCandidate)` derives
      it from `pendingIncoming.candidate` instead.
    `refreshAmeHeaderKeys` must be called wherever `auth.current` changes --
      three places today. A stale pair fails loudly (every frame refuses),
      which is the right way for a missed call to show up.
- Session id rotation keeps TWO ids apart, and collapsing them would be a
  silent disaster:

    auth.sessionId   the cryptographic identity, in every derived key, never
                     rotated
    sessionId        the header label, for routing and demux, rotated

  Rotating the label re-derives nothing. If they were one field, a rotation
  would change every traffic key and the session would go deaf.
- The session-id grace window IS reachable, unlike the epoch one that was just
  deleted, and for a reason worth keeping straight: it bounds frames already
  in the air, which is what a frame count is actually a good clock for, and
  DAC datagrams genuinely reorder past the assign message. It holds one
  integer, not a second set of keys.
- `src/protocols/relay/udp_forward.nim` is the VPS side and holds no key by
  design -- the VPS is the weakest CPU in the picture and authenticating there
  would cost a key derivation per datagram AND let the relay read everything.
  It is pure logic: no sockets, time passed in, same split as the DAC link
  modules.

  `ame/level3/dac_relay.nim` was NOT deleted. It is the authenticating
  endpoint relay, a different job from the blind forwarder, and it has its own
  suite. Worth a decision, not a guess.
- A test caught a real bug in the forwarder worth remembering: keepalive
  pacing keyed on "have we heard from the NAS" instead of "have we poked it"
  makes a DOWN NAS look permanently overdue, so the relay pokes on every
  single tick -- a poke storm from the weakest machine at the worst moment.
  `nasPoked` is a separate flag from `nasStarted` for exactly that reason.
- DECIDED: a package outlives exactly ONE rotation and is then discarded.
  Keeping more epochs alive is keeping more key material alive, and the point
  of rotating is that old keys stop existing. What changed is that the case is
  now LEGIBLE: `restoreAmeSecurePackage` sets `expired` and reports the epoch
  the package named, separately from a package whose bytes do not check out.
  Those two want opposite responses -- discard the first without a second
  thought, look into the second -- and one error string for both was hiding a
  real problem behind a routine one. `ameSecurePackageEpoch` reads the epoch
  off stored bytes with no key, so a caller can sort a pile before trying any.
- DECIDED and DONE: the bare, unauthenticated DAC1 framing is deleted.
  DacFrameHeader, DacDecodedFrame, DacFrameIdentity, the whole encode/decode/
  peek codec, the frame-flag pack pair, renderDacFrame(s), feedDacFrame,
  routeDacFrame and dacFrameOpensLink. Roughly 400 lines.

  The invariant that now holds, and that any future change must keep:

    DAC manages AME's parameters from what it observes.
    DAC may set a message KIND in an AME frame for repair/ack/request.
    DAC never sends a message without AME.
    AME needs no unauthenticated channel -- the first handshake included,
      which is sealed by signature or authority.

  It had no production caller. AmeDacRelay drops any datagram from an address
  holding no session, so a slot has always come from the handshake and never
  from a frame. The doc comment claiming it was for "a path probe before a
  session exists" described an intention nothing implemented.

  Import direction is worth stating because it is easy to get backwards:
  AME imports DAC. DAC never imports AME. That is what lets
  -d:bifrostDac=off delete the adaptive layer and leave a working wire.
- OPEN: the relay keepalive PAYLOAD is the caller's to supply. The relay holds
  no keys so it cannot produce anything the NAS would accept as authentic;
  what it sends must be something the NAS will answer or ignore cheaply from
  an unauthenticated source. Not yet decided what that datagram should be.
- `evaluation/tests/test_attack_surface.nim` is written from the attacker's
  chair: every test names WHAT THEY HOLD, WHAT THEY TRY, and HOW FAR THEY GET.
  The third one is the point -- it asserts on the specific error, because the
  check that refused an attack is the check that must never be weakened. If
  one of those strings changes, a layer of defence moved.

  Two findings from writing it, both worth keeping:

    a replay is stopped by the RATCHET, not the replay window. Using a
      message key destroys it, so the second copy finds no key. The window is
      the backstop behind that. If that assertion ever starts reading "AME
      replay rejected" instead, the ratchet stopped consuming its keys and
      forward secrecy went with it.
    a reused relay tag CAN misdeliver an answer to the wrong client. The
      relay is not a security boundary -- the bytes were sealed for somebody
      else and do not open -- but the test says so out loud rather than
      implying the relay prevents it. `clientIdleMs` is the lever.
- RECORDED LIMITATION, not a bug: an observer who can watch BOTH sides of the
  relay pairs the flows trivially, because the relay forwards bytes unchanged.
  Header protection and id rotation defeat an observer on ONE side. Nothing
  short of the relay re-encrypting would defeat both, and that would cost the
  relay its keylessness. There is a test that fails if this ever silently
  changes.
- Repair geometry differs sharply by preset and a test written against the
  wrong one looks like a protocol bug. Measured, not assumed:

    dscCleanLan    18 KB -> 16 chunks, ONE group, ONE XOR shard
                   budget: one lost chunk, full stop
    dscHeavyLoss   18 KB -> 36 chunks, THREE groups of 12, SIX Reed-Solomon
                   shards each; budget six per group, independently

  Two of the loss tests were written assuming several groups on a clean LAN
  and failed. The protocol was right and the tests were wrong.
- The 16 routines Otter lists as PLACEHOLDERS were checked one by one and are
  false positives: zero-value initializers (`initDacRepairTimer`,
  `initTls13SocketSession`), `noreturn` raisers for excluded primitives
  (`raiseExcludedSym` and siblings), and the `-d:ssl`-absent branch of
  `buildTlsContext` which raises by design. Nothing unfinished is hiding
  behind that count; Otter reads "short body returning a constant" as a stub.
- Sweep after the framing deletion. Three things it had orphaned, all found by
  asking Otter for readers rather than by reasoning about it:

    DacTaggedMessage.flags   NEVER READ ANYWHERE. I had claimed the loop still
                             set them "for its own use" -- it set them for
                             nobody. Gone, with DacFrameFlags and dacLinkFlags.
    DacTaggedMessage.sequence  written by tagDacBody, read nowhere. The AME
                             header carries a sequence and the replay window
                             runs over THAT one, so this was a second counter
                             that always agreed and nobody consulted. Gone,
                             with DacLink.nextSequence.
    bodyLenMode, maxBodyLen  plus DacBodyLenMode and dacSuperCleanMaxBodyLen.
                             They configured the width of a length field that
                             no longer exists, and were read only by the
                             validation that checked them against each other.

  Otter CONFIG dead fields 35 -> 27.
- The module `dac/level0/framing.nim` is now `wire_helpers.nim`. It holds
  little-endian readers/writers and two name lookups, and frames nothing;
  keeping the old name would have been the same kind of stale signpost the
  deletion was about. Eight importers, all updated.
- KNOWN and NOT swept: DacScenarioDefaults.ackMode. Set per profile, asserted
  by one test, and acted on by nothing -- the ACK cadence is INFERRED by
  level1/ack_policy.nim, which is precisely the design a declared mode
  rejects. It is read only to check a non-silent profile also set a batch
  size. It predates the framing removal, so deleting it is a separate
  decision, not fallout. Said out loud in dac/README.md rather than left for
  somebody to rediscover.
- What the DAC deletion cost in tests, and what replaced it. Nothing was
  dropped without its invariant being rehomed or explicitly retired:

    test_dac_link          carries DacTaggedMessage through the hostile pipe
                           instead of bytes. Loss, reordering and duplication
                           never cared about framing.
    test_dac_link_table    `admitAndFeed` stands in for `routeDacFrame`, doing
                           what AmeDacRelay does: admit from the session, then
                           feed the loop. Capacity, eviction, sweep and close
                           coverage is unchanged.
    test_wire_fuzz         fuzzes BODIES now, which is the input that still
                           exists -- what a peer WITH the keys can send.
    "a frame for another session is dropped"  -> moved to AME, where the
                           binding now lives. test_attack_surface covers it.
    "rubbish from an unknown address consumes no slot" -> retired. A stranger
                           cannot present a frame at all; the relay drops the
                           datagram before parsing. test_attack_surface's
                           "a flood from many addresses cannot exhaust the
                           relay" is the equivalent.
- `dacMagic`, `dacFormatVersion`, `dacBaseHeaderLen`, `dacExtendedHeaderLen`,
  `dacBaseFrameAscii` and the three `dac*BodyLenMode*` helpers went with the
  frame -- they described a header that no longer exists. `DacTaggedMessage`
  stays, carrying a kind and a body and nothing else. `DacFrameFlags` did NOT
  stay: an earlier note here claimed the loop still set flags "for its own
  use", and the sweep proved nothing ever read them.
- THE BIG ONE, and the shape of it is worth more than the fix: **a number
  nobody measured was being read as a measurement.** `measureDacPath` filled
  three of `DacPathStats`' seven fields and left four at zero. One of those
  four is `creditHint`, and `targetDacPathFromStats` opens with
  `creditHint <= 32` meaning "the receiver is out of buffer" -- the FIRST
  rule, so it fired before loss, MTU or round trip were even looked at.

  Every report DAC generated therefore said "I am drowning", and every link
  walked itself down the lane ladder one package at a time:

    clean -> mobile -> thin -> lossy -> recovery, in four packages, on a
    wire that had dropped nothing, with the reason given as "receiver
    pressure" on a receiver that was idle

  Measured, not reasoned about: two DacLinks, a perfect pipe, five packages.
  The existing tests never caught it because every one of them hand-builds a
  fully-populated `DacPathStats` -- none had ever used the report DAC itself
  produces.

  Fixed on both sides. The receiver now measures what it honestly can
  (`level1/path_meter.nim` plus `dacReceiveCreditChunks`), and the policy
  skips any rule whose input is zero. `mtuHint` is now the chunk size that
  GOT THROUGH, read off the sender's manifest, instead of this side's own
  configured chunk size -- which was a statement about this side's plans and
  about nothing else. `rttMs` is reported only when this link has sent
  something and been answered.
- The same shape appeared twice more, which is why it is worth naming: **a
  number that describes the SPEAKER'S OWN behaviour is not a measurement of
  the path.**

    reorderDepth   chunk order says what the sender's shuffle did. On a
                   flawless 34-chunk delivery it reads 31, which alone puts
                   the link over `dacShouldEnterLossyPath`. Left at zero on
                   purpose now; the honest measurement needs the CARRIER's
                   send counter (AME's monotonic sequence), because an
                   inversion in THAT is the network's doing. Worth wiring the
                   day the rule is wanted, not before.
    ACK holes      same cause. See below -- it was doing real damage.
- The ACK batch was being fed chunk ids by a shuffling sender, and it is
  written for a stream that arrives in the order it was sent. Measured on a
  perfect wire, 34 chunks, nothing dropped:

                              before        after
    receipts sent             6             1
    batch size                64 -> 2       64 (untouched)
    deadline                  100ms -> 5ms  100ms (untouched)
    sender told arrived       14 of 33      33 of 33
    parity re-sent for        20            0
    chunks already held

  Three separate bugs, all from the same assumption:

    1. the base floated to the FIRST arrival, so with a shuffle most of the
       package landed below it and `observeDacArrival` refused it. The
       function documents that contract -- "the caller answers by closing the
       batch and offering it again" -- and `feedDacChunk` was discarding the
       answer. Now the batch opens at chunk 0 with the manifest's chunk count
       as its window, and the refusal is honoured.
    2. closing slid the base by the whole SPAN, past sequences that had never
       arrived, putting them permanently out of reach. Now it slides by the
       arrived PREFIX only, so a hole keeps the window open over it.
    3. holes halved the levers. Now `holesMeanLoss` (set from this side's own
       scramble policy) decides whether they are evidence at all, and where
       they are not, the verdict comes from the stall timer instead -- which
       also flushes the batch on the spot, so the sender knows what it still
       owes before it spends a repair round.
- Two bugs at the AME/DAC seam, both about confusing "what arrived" with
  "what I could say about it":

    a finished package was DISCARDED when its commit could not be sealed.
      `applyLinkStep` sealed first and bailed on failure, so a payload that
      was parsed, repaired and digest-checked was thrown away to report that
      the receipt did not go out -- and since `finishDacIncoming` had already
      closed the receive, it was gone for good. The caller got `adrDropped`:
      the one answer that means nothing arrived. Now the event is decided
      from the link's own outcome first and the seal error rides alongside.
    a send that could not be sealed WEDGED the link. `beginDacPackage` claims
      the one outgoing slot before anything is sealed; nothing released it but
      a commit, which needs a peer that received something. Every later send
      answered "DAC link already has a package in flight", forever.
      `abandonDacPackage` is the way out, and `sendAmeDacPackage` rolls back
      and drops any half-sealed datagrams, so a send happens whole or not at
      all.
- A lane move used to rebuild the ACK policy under an open receive, throwing
  away where the batch was and what it had counted. The new lane seeds the
  NEXT receive; `openDacIncoming` calls `initDacAckPolicy` with the current
  defaults anyway.
- `test_dac_link`'s harness had a blind spot worth remembering: it watched for
  `dlkPackageComplete` only while feeding messages, never on the receiver's
  own tick. A package that finishes by rebuilding a group from parity already
  in hand completes ON the tick, so the run burned every remaining tick and
  reported failure for a payload sitting complete in the receiver. The loop
  reports the event; a harness has to read it.
- `AmeDacControlOpen` names the tuple `openAmeDacControl` returns. The same
  four fields were spelled out longhand at four call sites, and the wrapped
  spelling is one of the `nim-check.sh` false positives noted above.
- STILL OPEN, unchanged: `DacScenarioDefaults.ackMode` (set per profile, acted
  on by nothing); the relay keepalive payload; `dmkPathProbe`,
  `dmkPathSwitchRequest`, `dmkPathSwitchAck` and `dmkDriftPayload` are
  exported codecs with no branch in `feedDacMessage` -- a caller can build and
  seal one and the peer will answer `dlkIgnored`. Said out loud in
  `dac/README.md` under Module Split rather than left to be discovered.
- `docs/repo_structure.md` and `CONTRIBUTING.md` described a `.iron/` tree
  that does not exist and that the conventions forbid recreating. Corrected to
  `agents/`. The nimble file still has `findIronOverrideFile` looking for
  `.iron/.local.gitmodules.toml` -- dead, since nobody may create that
  directory, but it is build machinery and deleting it was not this task.
- DELETED, and each one for its own reason. `dmkPathProbe`,
  `dmkPathSwitchRequest`, `dmkPathSwitchAck` and `dmkDriftPayload` had bodies,
  encoders, decoders, fuzz tests and umbrella exports -- and no branch in
  `feedDacMessage`. A caller could build one, seal it and watch the peer
  answer `dlkIgnored`, which is worse than the feature being absent.

    PathProbe    "can I reach you on UDP port X?" -- and it could only travel
                 inside a sealed AME frame, so a session already existed and
                 the peer was already reachable. The question's precondition
                 was its answer. What is left of the job: the handshake
                 completes or it does not; PathStats measures quality;
                 recommendDacPathFromFailures walks the lane down on retries
                 and auth failures; dplBlockedUdpPath is chosen by config.
    PathSwitch   not merely redundant -- it is the one shape this protocol
                 refuses. Every DAC message is a fact about the SPEAKER; a
                 switch request is an instruction for the LISTENER, and
                 `newPath` is arbitrary, so one message could drop a peer from
                 clean to recovery in a single step. `feedDacPathStats` moves
                 a lane ONE step and only its own. `DacPathSwitchReason` stays
                 -- the vocabulary was useful, the message was not.
    DriftPayload a 29-byte pose packet whose own doc comment called it
                 "salvaged". Nothing in Bifrost is about poses.

  Kind bytes renumbered densely, 0x00..0x08. `dacMessageKindFromId` went from
  a 22-line case that listed every id a second time to a bounds check and a
  cast, so it cannot drift from the enum -- which it already had, once.
  `dacLinkHandlesKind` is now `k != dmkUnknown`.
- ackMode was a five-word vocabulary the loop ignored: every profile batched
  by count and deadline, so the table promised a metered link sent only NACKs
  and the recovery lane verified, and neither was true. Now each word does
  something the others measurably do not:

    damSilent    emits nothing at all. The sender learns a package landed from
                 the commit and from nowhere else.
    damNackOnly  emits only on a hole it can trust -- which, with a shuffling
                 sender, means the stall flush and not a mid-package gap. On a
                 clean 34-chunk delivery it sends ZERO receipts.
    damBatch     unchanged: count or deadline.
    damExplicit  one receipt per chunk.
    damVerified  batch pacing, plus the running commit count in every receipt.

  `damVerified` earns its keep in one specific way, and it is why the commit
  count stopped being a hardcoded zero: a PackageCommit is one datagram and
  can die like any other, so a receiver that reports "I have committed N" lets
  the sender release its package even when the commit never arrived.
  `DacOutgoing.peerCommitsAtStart` snapshots the last count seen; a DIFFERENT
  number coming back means the peer committed something, and with one package
  in flight that something is this one. Every other mode reports a fixed zero,
  so the comparison never fires for them -- that self-disabling is the guard,
  and there is a test pinning it.
- `ame/level2/session.nim` was 1796 lines and is now two files that answer two
  different questions:

    session.nim  1796 -> 932   WHAT a connection knows: the epoch, its keys,
                               the exchange that replaces them, the ratchet,
                               the settings
    framing.nim         953    WHAT one message looks like: seal, open, the
                               header protection wiring, replay, control
                               frames, and the AME/DAC seam

  The cut was verified before it was made: nothing in the first half
  referenced anything in the second. `framing.nim` re-exports `session`, so a
  module that seals frames imports one file and gets both halves, and
  `carriers.nim` exports framing upward for the umbrella. Two things had to
  move with the framing: the private `AmeSendRollback` type (only sealing ever
  undoes itself) and `readU32`. One private had to be exported --
  `restoreConfiguredAmeFomkeCache` -- because the exchange is genuinely split
  across the seam: the STATE half lives in session, the FRAME half in framing.
- `DacLink` carried `sessionId`, `laneId` and `epochId`, all written and never
  read -- the last of the "identity stamped into every frame" fields the DAC
  header deletion orphaned, and `epochId` was specifically the path-epoch
  counter PathSwitch would have incremented. Gone, which simplifies two public
  signatures a long way:

    initDacLink(sessionId, laneId, d, seed, epochId, policy, limits)
      -> initDacLink(d, seed, policy, limits)
    admitDacLink(T, key, sessionId, laneId, nowMs, epochId)
      -> admitDacLink(T, key, nowMs)

  WHO a link belongs to is the table's question, answered by the address it
  was admitted on; WHAT authenticates is the AME session beside it. A field
  that LOOKS like a binding and enforces nothing is worse than no field.
  `tagDacBody(S, kind, body)` -- which took the link only to `discard` it --
  became `dacMessage(kind, body)` in types.nim.
- The `.iron` machinery is out of the nimble file: `findIronOverrideFile`,
  `parseironOverrides`, `unquoteValue` and the overrides parameter threaded
  through `resolveDepSrc`. It read `.iron/.local.gitmodules.toml`, a file in a
  directory the conventions forbid recreating, so the TOML reader behind it
  was ~50 lines nothing could ever reach. Sibling checkouts do the same job
  with no file to write, and `resolveDepSrc` now says its three-step search
  out loud. 43 lines lighter, and `std/tables` came off the import line.
- dplSuperCleanPath is CONFIGURATION ONLY and that is correct, not a gap.
  Promotion needs `mtuHint >= 4096`, and the hint a receiver reports is the
  chunk size that actually got through -- a sender on the clean lane sends
  1200-byte chunks, so 1200 is all anyone can observe. You do not discover a
  32 KB path by only ever sending small pieces down it. Adaptation can still
  walk DOWN from it the moment the path disagrees. Written down in README.md
  under "The top lane is chosen, never discovered".
- Where the AME/DAC seam is now explained, for the next person who asks:

    README.md                     "The nine words DAC can say" -- the whole
                                  vocabulary as a table, byte by byte
                                  "How one word gets from DAC to the wire and
                                  back" -- four files, one job each, both
                                  directions
                                  "What DAC is allowed to change, and what it
                                  is not"
    ame/level2/framing.nim        the module header draws one frame and the
                                  seam, in the file that implements it
    dac/README.md                 "Four words DAC used to have"
    README.md "The numbered folders"  what level0..level3 actually mean
    ame/README.md "What is in this folder"  four questions, and which file
                                  answers each
- `ame/level3/handshake.nim` was 1835 lines and is now six files. It was
  already sectioned by `╭⟢` banners, and every cut landed exactly on one --
  which is the tell that the file had been several files for a while:

    handshake.nim             1835 -> 797   the four steps, and the four
                                            calls a caller makes
    handshake_identity.nim           793    who someone is, and whether you
                                            believe them
    handshake_transcript.nim         240    the running record both sides
                                            sign, and the AM1M proofs over it
    handshake_records.nim            108    the SHAPE of the four messages
    handshake_cookie.nim             144    proving you can receive where you
                                            claim to be
    (handshake_wire.nim              283    unchanged -- those four as bytes)

  Two things this fixed beyond the size:

    the three `AmeAuthentication` constructors were 1500 lines apart. PSK sat
      near the top with the PSK proofs; pinned and certificate sat at the very
      bottom under a banner saying "three authentication inputs" that held
      two of them. All three are together now, in identity, where the choice
      is one glance.
    `handshake_wire.nim` imported the whole 1000-line handshake to learn what
      a client hello contains. It imports `handshake_records.nim` now, which
      is 108 lines of types and nothing else.
- `ameCookieValid` and `issueAmeCookie` took an `AmeClientHello` and read two
  fields of it. They now take those two fields, which is what makes
  `handshake_cookie.nim` readable on its own: a cookie is about an ADDRESS,
  and it needs to know nothing about what a hello is.

    ameCookieValid(secret, peerId, nowUnix, hello)
      -> ameCookieValid(secret, peerId, nowUnix, sessionId, cookie)

  A comment at the test site claimed the cookie was bound to the hello's
  nonce and had to be replayed with it. It never was -- `cookieSubject`
  covers the address, the timestamp and the session id, deliberately NOT the
  nonce, so a client may retry with fresh key material without paying for a
  second round trip. The comment and the line it justified are gone, and
  there is a new check that a cookie cannot be carried to another session.
- NOT split further, on purpose: the certificate's byte form stays inside
  `handshake_identity.nim` rather than becoming a `_wire` file of its own.
  The whole point of that encoding is that there is ONE canonical form, used
  both as the thing the authority signs and as the thing that travels sealed.
  Putting the bytes in a different file from the signing is how a second form
  gets introduced by accident, which is the trap the design exists to avoid.
- Each of the five new files re-exports what it sits on, so one `import
  ./handshake` still gives a caller everything. The split is for reading.
