# Bifrost Exchange Protocols

Nim protocol library for transport, BFX2, DAC, AME, and FOMKE.

## Installation

Clone, then init the submodules **one level deep**. Bifrost's pragma
definitions, crypto, error correction, and SIMD tables all live in other
repositories, pinned here as submodules. A plain `git clone` on its own
leaves `submodules/` empty and every source file then fails with
`cannot open file: runePragmas`.

**NixOS**

```text
git clone https://github.com/siriuslee69/Bifrost-ExchangeProtocols.git
cd Bifrost-ExchangeProtocols
git submodule update --init
nix-shell            # brings nim, gcc, libsodium, openssl
nimble test
```

The library as a nix package, from the same one-level checkout:

```text
nix-build nix/package.nix        # -> result/lib/libbifrost_exchange_protocols.so
```

The flake form, `nix build '.?submodules=1'`, walks nested submodules too,
so it needs `git submodule update --init --recursive` first.

**Windows 11**

```text
git clone https://github.com/siriuslee69/Bifrost-ExchangeProtocols.git
cd Bifrost-ExchangeProtocols
git submodule update --init
nimble test
```

**One level, not `--recursive`.** One level is all Bifrost needs. Recursing
also pulls the vendored C sources of the dependencies (libsodium, liboqs,
openssl, PQClean, lz4, zstd):

```text
git submodule update --init      6 repositories, ~157 MB
git clone --recursive            plus their vendored C sources, ~4.6 GB
```

Both pass the full suite with no sibling checkouts present. Take
`--recursive` only to build the native crypto libraries from source.

Windows needs Nim 1.6+ with a working `gcc` on `PATH` (the Nim installer's
MinGW is enough). `nimble testTls` also needs the OpenSSL development
libraries; without them that one task stops with a message, and every other
task still runs.

Cloned without the submodules? The same command repairs it:

```text
git submodule update --init
```

**The desktop client only.** `nimble runWebui` needs one extra package:

```text
nimble install webui
```

**Where configuration lives.**

```text
configs/default.toml       <- THE config: name + version, every build switch,
                              and the start values ([runtime])
configs/iot.toml, ...      <- presets: only what differs from default.toml
userconfig.toml.template   <- copy to userconfig.toml for local overrides
```

One file controls the rest:

```text
configs/default.toml --+--> [project]  -> bifrost_exchange_protocols.nimble, nix
configs/<preset>.toml -+--> [nim] [define] [passC/L] -> the build (config.nims)
                       +--> [runtime]  -> compiled in as defaultBifrostConfig(),
                                          and /etc/bifrost/config.toml via nix
```

```text
nim c app.nim                      configs/default.toml
nim c -d:preset=iot app.nim        default.toml, then iot.toml over it
nimble test -d:preset=iot          tasks pass the preset on
nim c -d:preset=iot -d:tyrSimd=avx2 app.nim    the command line wins
```

The runtime values are compiled in, so a program needs no file at all. A
program that wants to read one at start-up names it; the second file
overrides only the keys it names. A preset file reads the same way (its
build sections are skipped):

```nim
var cfg = defaultBifrostConfig()                   # the preset, compiled in
if fileExists("userconfig.toml"):
  cfg = parseBifrostConfigText(readFile("userconfig.toml"), cfg)
applyBifrostConfig(cfg)                            # now the library uses it
```

Both calls validate before they return. An out-of-range value or an unknown
key raises an error. A typo in `userconfig.toml` therefore stops the program
at startup.

```text
key                          default   free to change?
---------------------------  --------  ------------------------------------------
maxTcpFrameBytes             16 MiB    yes, downward
maxDacFrameBytes             16 MiB    yes, downward
defaultAmeInboxCapacity      64        yes
defaultTimeoutMs             4000      yes
peerTrustRequired            true      keep true on anything reachable
fomkePregeneration           false     see "Preparing ahead"
fomkePregenerationMessages   8         yes (1 .. 4096)
fomkeReorderCeiling          64        yes (4 .. 4096), see FOMKE
fomkeMaxJump                 4096      yes (1 .. 1048576), see FOMKE Step 8
ameLayoutHex                 ""        "" = derived from the build; a value
                                       pins it (every algorithm in it is then
                                       compiled, see "Tiny devices")
ameInitialTierHex            ""        only together with every endpoint
ameMinPqKems                 1         yes: fewest post-quantum KEMs any
                                       selection keeps on (hello, requests).
                                       The iot and iot-min presets use 0.
ameSignedExchanges           false     false = requests tagged under the
                                       session secret; true = signed, and
                                       unsigned ones denied (not AM1P)
ameLivenessQuietMs           15000     yes (1000 .. 86400000), see "Liveness"
ameLivenessMisses            3         yes (1 .. 100), see "Liveness"
```

## Definitions ✦

Every term below keeps exactly this meaning for the whole document. No
synonyms are used. A term used in only one section is defined at the top of
that section, under **Definitions**. An abbreviation carries its definition
in brackets the first two times it is used after that.

**Protocol names**

- `DAC` := Data Adaptive Connection. Delivery: chunks, receipts, repair.
- `AME` := Adaptive Message Encryption. Algorithm slots, handshake, sessions.
- `FOMKE` := Forward-Only Message Key Extension. One fresh key per message.
- `XHKDF` := XOR Hash Key Derivation Function. Runs each chosen hash
  (BLAKE3, SHAKE256, Gimli) over the same secret bytes and XORs the answers.
  Turns secret bytes into any number of key bytes.
- `BFX2` := Bifrost Exchange format 2. Tagged binary envelopes.

**Cryptographic terms**

- `KEM` := key encapsulation mechanism. A public-key exchange after which both
  endpoints hold the same secret bytes.
- `KEM exchange` := one run of every switched-on KEM, public keys one way and
  ciphertexts back.
- `KDF` := key derivation function. A one-way function from secret bytes to
  key bytes.
- `MAC` := message authentication code. The ALGORITHM that computes a tag.
- `tag` := the BYTES a MAC outputs. A changed byte in the covered input gives a
  different tag.
- `AEAD` := authenticated encryption with associated data. Encryption plus one
  tag over the ciphertext and over extra unencrypted bytes.
- `AAD` := associated data. The unencrypted bytes an AEAD tag also covers.
- `PSK` := pre-shared key. Secret bytes both endpoints received before the
  first handshake.

**Actions**

- `seal` := encrypt, then compute the tag over the ciphertext and the AAD.
- `open` := check the tag first; decrypt only if it matches.
- `unencrypted` := readable by anyone who sees the bytes. The opposite of
  sealed.
- `erase` := overwrite secret bytes in memory, then release them.
- `refuse` := stop with an error message; nothing changes.
- `discard` := throw bytes away with no error message.

**Roles and units**

- `endpoint` := one of the two programs in a conversation.
- `initiator` := the endpoint that sends the first handshake record.
- `responder` := the other endpoint.
- `frame` := one AME unit on the wire: header plus sealed body.
- `datagram` := one UDP packet.
- `message` := one payload a caller hands to FOMKE for one frame.
- `package` := a sealed blob meant to be stored or relayed, cut into chunks
  by DAC.
- `chunk` := one piece of a package.

**Session terms**

- `session` := the state two endpoints share after one handshake.
- `epoch` := one numbered key generation inside a session. Epoch 1 starts at
  the handshake.
- `rotation` := the switch from epoch n to epoch n+1.
- `lane` := one direction of traffic. Lane 1: initiator to responder. Lane 2:
  responder to initiator.
- `slot` := one position in a session's algorithm list.
- `layout` := the fixed, ordered algorithm list of a session: up to eight
  slots per family (KEM, cipher, MAC, hash, signature, KDF).
- `mask` := one byte per family; bit i set means slot i is switched on.
- `tier` := one mask per family, plus a tier id.
- `family` := one of the six algorithm kinds of a layout (`AmeFamily`: afKem,
  afCipher, afMac, afHash, afSignature, afKdf). A mask is read as
  `tier.masks[afKem]`.
- `carrier` := how a frame travels: `acrTcp` (one stream) or `acrDac` (one
  datagram per frame). Seal and open take it as a value:
  `sealAmeFrame(S, acrDac, payload)`, `openAmeFrame(S, acrDac, frame)`.
- `shard` := one piece of a DAC package (`DacShard`): data, parity or repair,
  told apart by `kind`.
- `Answer[T]` := what a routine hands back: `ok`, `value`, `err`
  (Fylgia-Utils). `openAmeFrame` answers `Answer[AmePacket]`.

Example 1. A layout with ciphers `[XChaCha20, Gimli, AES-CTR]` and a cipher
mask `1100_0000` switches on XChaCha20 (slot 0) and Gimli (slot 1). AES-CTR
(slot 2) stays switched off.

## Read This First 🌊

**Definitions**

- `carrier` := the transport under AME: TCP (a byte stream) or DAC
  (datagrams).
- `DAC kind` := the first byte of a DAC word. It says which of twelve DAC words
  follows.

```text
+---------------- Application ----------------+
| plaintext file, message, archive, or record  |
+----------------------|-----------------------+
                       v
+---------------- AME security ----------------+
| trust -> layout + tier -> epoch              |
| -> optional compression -> seal / open       |
| -> FOMKE per-message keys                    |
+----------------------|-----------------------+
                       v
+---------------- DAC delivery -----------------+
| manifest -> chunks -> parity -> repair        |
| -> digest check -> commit receipt             |
+----------------------------------------------+
```

AME (Adaptive Message Encryption) owns the crypto toolkit and the live
session (epochs (numbered key generations), triggers, handshake, carriers,
replay). **DAC (Data Adaptive
Connection) writes no frame of its own.** It decides parameters, and AME
carries its words.

### Which one is on the outside? ⌜guide⌟

The answer differs between a live frame and a stored package.

**A live frame: AME is outermost. There is no DAC header.**

```text
+------------------------------ one AME frame --------------------------------+
| AME header 26 B (session, lane, sequence, kind, class)                      |
|   unencrypted: a receiver must read it to pick its keys.                    |
|   every byte of it is covered by the tag below (it is the AAD)              |
|  +-------------------- FOMKE envelope 13 B ---------------------------------+|
|  | epoch | index | lane | tag | ciphertext                                 ||
|  |   opened once -> application bytes. There is no second layer.           ||
|  +--------------------------------------------------------------------------+|
+-----------------------------------------------------------------------------+
```

A DAC word travels INSIDE that ciphertext. Its DAC kind is the first byte:

```text
AME frame, kind = 0x0B DacControl        <- ampkDacControl
  -> sealed body -> [ DAC kind u8 | DAC body ]
```

The DAC kind is readable only after the tag matched. There is no unencrypted
DAC header, and an endpoint without the key cannot present a DAC kind.

**A stored package: DAC is outermost, around bytes AME already sealed.**

```text
plaintext
   |  AME seals it ONCE
   v
[ "ASP" | ver | epoch | nonce | tag | ciphertext ]      one sealed blob
   |  DAC cuts it into chunks and adds parity
   v
[chunk][chunk][chunk][chunk]  +  [parity shards]        DAC, outside
```

Seal, then add repair data. A relay without any key can rebuild a lost chunk
from parity. The one tag over the whole blob is checked at the end, by the
receiving endpoint, on the rebuilt bytes.

```text
OWNERSHIP (API)
  app  ->  AmeSession  ->  FOMKE  ->  DAC / TCP carrier

WIRE, live frame (outer to inner)
  [stream length prefix 4, TCP only]
    -> AME header 26
      -> FOMKE envelope 13 + tag + ciphertext
        -> application bytes, or [DAC kind u8 | DAC body]

WIRE, stored package (outer to inner)
  DAC chunk + parity
    -> ASP envelope 15 + nonce + tag + ciphertext
      -> application bytes
```

| | decides | writes bytes on the wire |
|---|---|---|
| **AME** | algorithms, identity, AAD (associated data) | yes, the frame |
| **FOMKE** | the key for one message | its 13-byte envelope header |
| **DAC** | chunk size, parity, receipt pacing, repair timing, path lane | no for frames; yes for packages |

See [Wire Formats: Low-Level View](#wire-formats-low-level-view) for exact bytes.

### The twelve DAC words ୨୧

DAC writes no bytes itself. It has twelve words, and AME carries them. The list
is the whole of `DacMessageKind`:

| byte | word | sent by | meaning |
|---|---|---|---|
| `0x00` | Unknown | nobody | a first byte no word claims; the frame is discarded |
| `0x01` | PathStats | receiver | "this is what I measured about the path" |
| `0x02` | PackageManifest | sender | "a package follows: this many chunks, this size, this digest" |
| `0x03` | PackageChunk | sender | one chunk |
| `0x04` | ParityShard | sender | repair data; rebuilds a lost chunk without a request |
| `0x05` | AckRange | receiver | "these chunks arrived" |
| `0x06` | RepairHint | receiver | "these chunks did not arrive; send them again" |
| `0x07` | RepairChunk | sender | one chunk, sent again |
| `0x08` | PackageCommit | receiver | "everything arrived and the digest matches" |
| `0x09` | Brake | a relay only | "slow down": one byte, level 0..3 (an order, not a fact) |
| `0x0A` | BrakeStance | a neighbour | "I will / will not follow a Brake", sent once at the start |
| `0x0B` | Admin | a controller | "change your own settings": the body is opaque, the APPLICATION defines the commands and who may give them |
| `0x0C` | AdminReply | the controlled end | the answer to an Admin |

Each of the twelve real words has a branch in `feedDacMessage`. No DAC kind
arrives and is ignored. Brake is the one word that orders instead of stating;
only a relay may say it (`src/protocols/dac/README.md`, "The Brake").

> Four more words existed: a path probe, a path-switch request and its ack,
> and a realtime pose packet. None had a branch in the loop. See
> `src/protocols/dac/README.md`, *Four words DAC used to have*.

### How one DAC word reaches the wire and comes back ❮💕❯

```text
  SENDING                                        module
  ------------------------------------------     ---------------------------
  1. the loop decides what to say                dac/level3/link.nim
       -> DacTaggedMessage(kind, body)
                    |
  2. the relay finds this endpoint's session     ame/level3/dac_relay.nim
       one address -> one slot -> one session
                    |
  3. the DAC kind goes in FRONT of the body,     ame/level2/seal_open.nim
     and the pair is sealed                        sealAmeDacControl()
       [ kind u8 | body ]  ->  AME frame
                    |
  4. the socket sends it                         ame/level3/dac_endpoint.nim


  RECEIVING                                      module
  ------------------------------------------     ---------------------------
  1. a datagram arrives from an address          ame/level3/dac_endpoint.nim
                    |
  2. no session for that address: discard        ame/level3/dac_relay.nim
       nothing is parsed, nothing is allocated
                    |
  3. the frame is opened, and ONLY THEN is the   ame/level2/seal_open.nim
     DAC kind read                                 openAmeDacControl()
       AME frame -> [ kind u8 | body ]
                    |
  4. the loop acts on a DAC kind it can trust    dac/level3/link.nim
       feedDacMessage(link, kind, body)
```

Step 3 is the security argument:

```text
  the DAC kind is INSIDE the ciphertext, not in a header

    an observer   cannot tell a receipt from a repair hint: the byte that
                  says which one is sealed with everything else
    an outsider   cannot present a DAC kind: a frame whose tag fails never
                  reaches step 4
    an endpoint   cannot rewrite one: the tag covers it
```

### What DAC may change, and what it may not ⟡

**Definitions**

- `path lane` := one row of DAC transport numbers (chunk size, parity width,
  receipt batch, receipt deadline, repair wait, repair rounds). Not the same
  thing as a traffic lane (lane 1 / lane 2).

```text
  a PathStats word arrives
        |
  recommendDacPathFromStats()   one step, never a jump
        |
  a new DacPathLane  ->  dacDefaultsFor()  ->  chunk size, parity width,
                                               receipt batch, receipt deadline,
                                               repair wait, repair rounds
```

Every number in a path lane is about **how bytes are cut and paced**. None
touches a key, an algorithm, a tag length or the padding policy. A test fails
if that line is ever crossed: link conditions must never lower protection.

```text
  DAC may say       "send smaller chunks, send more parity, answer sooner"
  DAC may NEVER say "use a weaker cipher, a shorter tag, no padding"
```

## Quick Start

Large AME handshake records can use native DAC packages with
`sendAmeHandshakeDac` and `feedAmeHandshakeDatagram`, including repair for
a lost shard. See [the wire format and limits](docs/handshake-packages.md).

Three relays carry traffic through a machine in the middle:
`relaySuperFastUDP` (bytes only, no key), `relayFastExtraFrame` (one
handshake with the relay reaches every target it shows you, with an
end-to-end AM1S/AM1P session the relays cannot read) and
`relaySlowExtractEncrypt` (the relay opens, judges and re-seals every
frame). See [Three relays, side by side](#three-relays-side-by-side-),
[docs/routing.md](docs/routing.md), `nimble exampleRelayFast` and
`nimble exampleRelaySlow`.

Each relay also takes one restriction mode, which decides who may talk to
whom: `rmGroup` (one group object of members, endpoints and the links between
them), `rmListed` (accept and reject lists of source addresses) or `rmAllowed`
(per connection, the senders allowed to reach it; empty means nobody). They are
compiled in or out with `-d:bifrostRestriction=`, and switched on at run time
with `setRelayRestriction`. Devices set their own part with AME kind 0x17. A
refused frame is answered once per interval (`setRestrictionAnswerMs`, default
1000 ms), and the rest are dropped silently. See
[docs/restriction.md](docs/restriction.md).

```nim
import bifrost_exchange_protocols

const myKems: AmeKemAlgorithms = [
  akaFireSaber,
  akaFireSaber,
  akaX25519
]

var
  layout = defaultAmeLayout(myKems)
  initial = initAmeMaskTier(layout, 10'u32,
    initAmeTierMasks(0b10000000'u8, 0b10000000'u8, 0b10000000'u8,
      0b10000000'u8, 0b10000000'u8, 0b10000000'u8))
  stronger = fullAmeMaskTier(layout, 20'u32)
  path = initAmeTierPath(layout, [initial, stronger])

path.setCurrentAmeTier(initial)
path.setTrigger(1, 200'u64)
```

Run the examples and the tests:

```text
nimble exampleAmeExactPath
nimble exampleSecurePackage
nimble exampleFomke
nimble test
```

## Small Builds

**Definitions**

- `family` := one algorithm kind in a layout: KEM, cipher, MAC, hash,
  signature or KDF.
- `slim build` := a build compiled with fewer KEM, signature or symmetric
  families, or one carrier.

A device with one KEM (key encapsulation mechanism) and one carrier (TCP or
DAC) needs no
code for the others. Six build flags decide what enters the binary. The
source code stays the same between a full build and a slim build.

```text
nim c -d:bifrostKems=mlkem,x25519 -d:bifrostCarriers=dac firmware.nim
```

```text
+---------------------------+-------------------------+---------------------+
| flag                      | accepted values         | default (no flag)   |
+---------------------------+-------------------------+---------------------+
| -d:bifrostKems=<list>     | x25519 mlkem saber      | every slot          |
|                           | ntru frodo hqc     |                     |
|                           | or one slot: lightsaber |                     |
|                           | mlkem768 hqc1 . |                     |
|                           | (configs/default.toml)  |                     |
+---------------------------+-------------------------+---------------------+
| -d:bifrostSigs=<list>     | ed25519 dilithium       | every slot          |
|                           | falcon sphincs, or one  |                     |
|                           | slot: falcon512 ...     |                     |
+---------------------------+-------------------------+---------------------+
| -d:bifrostSymmetric=      | blake3 sha3 gimli       | all seven           |
|   <list>                  | chacha20 aes poly1305   | primitives          |
|                           | argon2                  |                     |
+---------------------------+-------------------------+---------------------+
| -d:bifrostCarriers=<list> | tcp dac                 | both carriers       |
+---------------------------+-------------------------+---------------------+
| -d:bifrostHandshakes=    | am1a am1s am1p am1ps    | all four modes      |
|   <list>                  | (am1p+s also accepted)  |                     |
+---------------------------+-------------------------+---------------------+
| -d:tyrSimd=<list>         | scalar native sse2 avx2 | scalar              |
|   (Tyr's flag)            | aesni neon              |                     |
+---------------------------+-------------------------+---------------------+
```

BLAKE3 is always compiled, whatever the list says: AME normalises MAC (message
authentication code) outputs and derives Argon2's salt with it. The symmetric
flag names *primitives*, not slots (positions in a layout). One primitive
serves several families:
removing `sha3` removes one MAC (message authentication code) slot, two hash
slots and one KDF (key
derivation function) slot at once.

Hybrid signature slots need two families. `asaEd25519Falcon512Hybrid` exists
only when `ed25519` and `falcon` are both compiled. The compile error names
what is missing.

Size of a program that runs one two-slot KEM (key encapsulation mechanism)
exchange and generates its
signing keys, `-d:release`, x86-64:

```text
  everything ...................................... 747 336 bytes
  + kems=mlkem,x25519  carriers=dac ............... 506 432 bytes   (-32%)
  + sigs=ed25519  symmetric=blake3,chacha20 ....... 249 272 bytes   (-67%)
```

The flags do not change the wire. Every slot (position in a layout) number
keeps its meaning, so a
slim build and a full build understand each other wherever they share an
algorithm. A slim build refuses a layout (the ordered algorithm list) that
names a missing slot, when the
layout (the ordered algorithm list) is built or decoded, before any key
exists. Naming a missing family as
a constant does not compile, and the error names the flag.

One wire change happened once, for another reason: **Ed448 is gone.** It
existed only in liboqs, and keeping it forced every AME build to link liboqs.
The signature slot ids are renumbered without gaps (Ed25519 is still 0x01;
everything after it moved down by one). AME no longer depends on liboqs.

Check all slim profiles at once:

```text
nimble testMinimalAme        # algorithm and carrier flags
nimble testHandshakeFlags    # each AM1 mode alone, and mixes
nimble testPresetLayout      # a pinned layout always gets its algorithms
```

### Tiny devices (under 100 KB of RAM) 🌱

**Definitions**

- `flash` := where the program itself sits. It is read, never written.
- `RAM total` := globals + the most heap alive at once + the deepest stack.
  This is what a device must have free.
- `rank` := how many polynomials one Saber key is built from. LightSaber
  uses 2, Saber 3, FireSaber 4.

Every flag below passes straight through Bifrost into Tyr. Nim flags are
global, so Tyr sees them without Bifrost doing anything:

```text
  nim c  -d:bifrostKems=lightsaber,x25519      -d:tyrSimd=avx2  app.nim
           |                                     |
           Bifrost: exactly these two slots.     Tyr + SIMD-Nexus: vector
           config.nims also tells Tyr to size    code (omit = scalar)
           its Saber arrays for LightSaber
           (-d:saberMaxRank=2, 8 KB -> 2 KB)
```

```text
+------------------------------+-------------------------------------------+
| flag                         | what it does on a tiny device             |
+------------------------------+-------------------------------------------+
| -d:bifrostKems / Sigs /      | keep only the named families or single    |
|   Symmetric / Carriers       | slots (lightsaber, hqc1, ...);    |
|                              | every word: configs/default.toml          |
| -d:bifrostDac=off            | leave out DAC's adaptive layer; the DAC   |
|                              | wire format itself stays                  |
| -d:bifrostHandshakes=am1p    | keep only the named AM1 modes (any list). |
|                              | AM1P alone drops every certificate and    |
|                              | signature routine: Ed25519 is not linked. |
|                              | A left-out mode does not compile, and one |
|                              | arriving from the wire is refused.        |
| bifrostKems=lightsaber       | also sizes Tyr's Saber matrices for       |
|   (no separate flag)         | LightSaber: 8 KB -> 2 KB each, about      |
|                              | 14 KB less stack. config.nims derives     |
|                              | -d:saberMaxRank from the chosen slots.    |
| -d:tyrSimd=scalar            | plain code, one value at a time: the      |
|   (the default)              | smallest, runs on every CPU. `avx2`,      |
|                              | `neon`, `native` switch on vector code;   |
|                              | the C flags come with them. Same flag     |
|                              | inside Tyr (Tyr-Crypto/tyr_simd.nims).    |
| -d:release --opt:size        | optimise for size. The bounds checks stay: |
|                              | dropping them (-d:danger) saves 10 KB of  |
|                              | 250 KB and lets a stranger's wrong length |
|                              | read or write the memory beside a buffer. |
| -d:useMalloc                 | use the C library's allocator. Nim's own  |
|                              | takes memory in large blocks.             |
| -d:noSignalHandler           | no crash handler                          |
|   --panics:on                |                                           |
| --passC:-flto --passL:-flto  | let the C compiler drop and merge code    |
|                              | across all files (link-time optimising)   |
| --passC:-ffunction-sections  | put every routine in its own section, so  |
|   --passC:-fdata-sections    | the linker can throw away unused ones     |
|   --passL:-Wl,--gc-sections  |                                           |
| --passC:-fno-unwind-tables   | drop about 40 KB of tables Nim never      |
|   --passC:-fno-asynchronous- | reads (its exceptions do not unwind the   |
|   unwind-tables              | C stack)                                  |
+------------------------------+-------------------------------------------+
```

You do not type any of this. Every switch above is written down once, in
`configs/iot.toml` (AM1P or AM1P+S, LightSaber) and `configs/iot-min.toml`
(AM1P, X25519 only):

```text
nim c -d:preset=iot firmware.nim
```

**Pinned bitmasks can never lack their algorithms.** `iot.toml` also pins
the AME layout (`[runtime.ame] ameLayoutHex`: which algorithms a session
offers) next to the flags that compile them, so the two sit in one file. If
they ever disagree, the build does not quietly produce a program that
cannot run its own layout:

```text
layout names ...           flags compile ...      the build
-------------------------  ---------------------  ---------------------------
ML-KEM-768                   saber, x25519          compiles mlkem too, and
                                                  prints a warning naming it
(same)  + -d:bifrostStrictConfig                  stops with an error instead
FireSaber                  lightsaber, x25519     compiles FireSaber too, and
                                                  sizes Saber arrays for it
                                                  (saberMaxRank follows)
FireSaber                  an explicit            stops: Tyr's arrays would be
                           saberMaxRank = 2       too small for it
```

Added families use the same `tyrSimd` as the rest of the build. The check
runs while compiling (`src/protocols/ame/level1/preset_layout.nim`).

The numbers below are written by `nimble benchLowMem`. It builds
`evaluation/benchmarks/lowmem/lowmem_probe.nim` once per profile. The probe
runs one whole handshake and seals and opens one frame. Then the numbers
here are replaced. The probe runs **both** ends in one program, so heap and
stack are an upper bound: a device holds one end.

<!-- lowmem:begin -->
```text
+----------------------------------------+-----------+-----------+-----------+-----------+-----------+
| profile                                | program   | RAM total | heap peak | stack     | globals   |
+----------------------------------------+-----------+-----------+-----------+-----------+-----------+
| AM1P, whole library, -d:release        | 1190.9 KB |  274.6 KB |   26.7 KB |   55.3 KB |  192.6 KB |
| AM1P, whole library, iot compiler      |  460.0 KB |   89.4 KB |   26.7 KB |   53.0 KB |    9.6 KB |
| AM1P, X25519            [iot-min]      |  220.9 KB |   46.9 KB |    9.1 KB |   32.6 KB |    5.2 KB |
| AM1P, ML-KEM-768 + X25519              |  247.7 KB |   99.6 KB |   38.8 KB |   55.1 KB |    5.7 KB |
| AM1P, LightSaber + X25519              |  239.3 KB |   70.4 KB |   26.8 KB |   37.9 KB |    5.7 KB |
| AM1P or AM1P+S, LightSaber   [iot]     |  252.7 KB |   78.1 KB |   34.3 KB |   37.9 KB |    5.8 KB |
| AM1P+S, LightSaber + X25519, Ed25519   |  252.7 KB |   78.1 KB |   34.3 KB |   37.9 KB |    5.8 KB |
| AM1S, LightSaber + X25519, Ed25519     |  239.0 KB |   74.5 KB |   30.2 KB |   38.8 KB |    5.5 KB |
| AM1P+S, LightSaber, whole Saber family |  252.7 KB |   91.9 KB |   34.3 KB |   51.8 KB |    5.8 KB |
| AM1P+S, LightSaber, AVX2               |  256.4 KB |   78.1 KB |   34.3 KB |   38.0 KB |    5.8 KB |
+----------------------------------------+-----------+-----------+-----------+-----------+-----------+
```

Code per module, profile "AM1P+S, LightSaber + X25519, Ed25519":

```text
+------------------------------------------+-----------+
| module                                   | code      |
+------------------------------------------+-----------+
| Bifrost AME handshake     (ame/level3)   |   58.1 KB |
| Bifrost AME session/frame (ame/level2)   |   35.5 KB |
| Bifrost AME suites/keys   (ame/level1)   |   32.9 KB |
| the probe itself                         |   20.0 KB |
| Bifrost FOMKE ratchet     (fomke)        |   14.9 KB |
| Tyr Ed25519                              |   12.2 KB |
| Tyr hashes (BLAKE3, SHA-3)               |    9.2 KB |
| C library / start-up                     |    6.8 KB |
| Tyr X25519                               |    6.3 KB |
| Tyr other (MACs, random, helpers)        |    6.1 KB |
| Tyr Saber                                |    4.9 KB |
| Nim runtime (system)                     |    4.2 KB |
| Bifrost other                            |    2.5 KB |
| Tyr ciphers (ChaCha20)                   |    2.4 KB |
| Bifrost AME bytes         (ame/level0)   |    1.0 KB |
| Nim runtime (std)                        |    0.7 KB |
| Bifrost DAC wire          (dac)          |    0.4 KB |
+------------------------------------------+-----------+
| total named code                         |  218.1 KB |
+------------------------------------------+-----------+
```
<!-- lowmem:end -->

HQC, Frodo and the large signatures (Falcon, Dilithium, SPHINCS+) do not
fit: their keys alone are several KB to tens of KB. For AM1S and AM1P+S under
100 KB, use Ed25519.

## Native TLS 1.3

`nimble testNativeTls` exercises the deterministic in-memory handshake and
checks its key digest. `nimble testNativeTlsInterop` runs the client and server
against OpenSSL.

**Definitions**

- `TLS` := Transport Layer Security, the standard encrypted stream protocol.
- `engine` := the TLS state machine without a socket: bytes in, bytes out.

Bifrost exports a TLS 1.3 client and server engine. The first profile is
narrow on purpose:

```text
TLS version       TLS 1.3 only
Key exchange      X25519
Record cipher     ChaCha20 + one-time Poly1305
Hash and KDF      SHA-256 + HMAC/HKDF-SHA-256
Certificate key   Ed25519
Client trust      caller-supplied pinned Ed25519 root
Identity          DNS or IP Subject Alternative Name
Application       caller-owned bytes, such as HTTP/1.1
Compression       none at the TLS record layer
```

The engine owns no socket:

```text
TCP / AsyncSocket / memory test
             |
             v
 feedTls13Client / feedTls13Server
             |
             +-> outbound TLS records
             +-> authenticated application bytes
             +-> connected / closed / error state
```

Server setup:

```nim
import bifrost_exchange_protocols

var config = Tls13ServerConfig(
  certificateChainDer: @[leafCertificateDer],
  ed25519SecretKey: serverSecretKey,
  alpn: @["http/1.1"]
)
var server = initTls13ServerSession(config)

# Pass each TCP fragment to the engine, in any size.
var output = server.feedTls13Server(networkBytes)
for record in output.outbound:
  sendToPeer(record)
for plaintext in output.applicationData:
  handleAuthenticatedBytes(plaintext)
```

Many domains on one server: each domain gets its own certificate, picked by the
name the browser asks for (the "server name" in its first message). The fields
above are the DEFAULT, shown for a name nobody holds or no name at all:

```nim
var config = Tls13ServerConfig(
  certificateChainDer: @[defaultLeafDer],        # the default certificate
  ed25519SecretKey: defaultSecretKey,
  alpn: @["http/1.1"],
  identities: @[
    Tls13ServerIdentity(names: @["example.com", "www.example.com"],
      certificateChainDer: @[exampleLeafDer, exampleIntermediateDer],
      ecdsaPrivateScalar: exampleScalar),
    Tls13ServerIdentity(names: @["*.sites.example.org"],      # one label
      certificateChainDer: @[wildLeafDer],
      rsaPrivateKeyDer: wildKeyDer)])
var server = initTls13ServerSession(config)     # every key is checked here
```

```text
browser asks for     server shows         names are compared in lower case;
-------------------  -------------------  "*.x.org" matches ONE label ("a.x.org"),
www.example.com      example.com's        not "a.b.x.org" and not "x.org"; when two
a.sites.example.org  the wildcard one     identities answer, the first in the list
other.net, nothing   the default          wins; at most 512 certificates
```

A key that does not belong to its leaf, an empty or spaced name, or more than
512 certificates raise `ValueError` when the session is made, never on a
visitor's first handshake. Tests: `evaluation/tests/test_tls13_identities.nim`.

A reply longer than one TLS record (16383 bytes) is cut into records by
`encodeTls13ServerApplication` itself; the caller hands over the whole reply.
Tests: `evaluation/tests/test_tls13_big_reply.nim`.

**An HTTPS request with no OpenSSL.** `httpsRequest` connects, runs the TLS 1.3
handshake, checks the server's certificate chain against a list of trusted roots
and its name against the host you asked for, sends one HTTP/1.1 request, and reads
the whole reply (Content-Length, chunked or until close):

```nim
import bifrost_exchange_protocols/protocols/tls13/trust_roots      # the machine's roots
import bifrost_exchange_protocols/protocols/http/level2/https_client

var roots = loadRootsFile("")          # "" = $SSL_CERT_FILE or /etc/ssl/certs/ca-certificates.crt
doAssert roots.ok, roots.err           # Windows has no such file: name one, loadRootsFile("cacert.pem")
var reply = httpsRequest("acme-v02.api.letsencrypt.org", 443, "GET", "/directory",
  @[], "", roots.roots)                # headers, body; the time limit is 15 s for the whole exchange
if reply.ok:
  echo reply.status, " ", reply.body.len, " bytes"
else:
  echo reply.err                       # "no answer in time", the chain's problem, ...
```

```text
what is checked                          how
---------------------------------------  -------------------------------------------------
the chain ends in a root you trust       Tyr's chain walk; RSA, ECDSA P-256 and P-384, Ed25519
the certificate holds the host's name    the subject alternative names
the certificate is valid now             `nowUnix` (default: the clock)
a request cannot become two requests     host, method, path and header text are checked
                                         before a socket is opened
the reply is bounded                     8 MiB, a head of 64 KB, 100 header lines, a length
                                         of 9 digits; chunk sizes of 15 digits at most
every wait has a time                    one deadline for connect, handshake and reply
```

Tried by hand against the real servers of Let's Encrypt (production and staging),
Google, GitHub and example.org (`nim r tools/https_get.nim https://...`): the chain
of the ACME servers is all ECDSA with P-384 intermediates, which needs
Tyr's `ecdsa_p384`. 107 of the 118 roots of a system bundle are usable; the others
(P-521 keys and the like) are skipped and counted. Tests: `evaluation/tests/test_https_client.nim`
(offline, against a local TLS server thread).

Run `nim r examples/acme_get_certificate.nim` to compute an HTTP-01
response offline. For a live staging order, read the example first.
It requires an explicit `--staging --agree-terms EMAIL DOMAIN [DOMAIN ...]`,
serves challenges through your web server at `/var/www/acme` and writes
the certificate and keys into a fresh `acme-*` directory. Run it from
a private directory. Staging certificates are for testing.

A note on reading sockets: Nim's `recv(size, timeout)` waits until `size` bytes have
come. A TLS server's first flight is shorter than any useful `size`, so such a read
sits until its deadline with the answer unread. Use `readAvailableSocket` (it takes
what is there); `client_socket.nim` does.

Client setup:

```nim
var config = Tls13ClientConfig(
  pinnedRootCertificateDer: rootCertificateDer,
  serverName: "service.example",
  alpn: @["http/1.1"],
  nowUnix: currentUnixTime
)
var client = initTls13ClientSession(config)

sendToPeer(client.startTls13Client())
var output = client.feedTls13Client(networkBytes)
```

Both directions handle fragmented and joined records, sealed alerts,
`close_notify`, and post-handshake `KeyUpdate`. Handshake secrets and copied
schedule secrets are erased once the traffic keys exist.

This profile is narrow on purpose. It offers ONE cipher suite (ChaCha20-Poly1305
with SHA-256) and ONE key group (X25519); it has no HelloRetryRequest (a server
that insists on another group is refused), no client certificates, no session
resumption and no 0-RTT. Certificates: chains of intermediates are checked against
a set of roots (`trustedRootsDer`, `trust_roots.nim` loads a system bundle), or one
pinned root; the keys may be Ed25519, RSA or ECDSA P-256 (the server's own) and
P-384 (issuers, through Tyr). Real servers that answered it (2026-11-26): Let's
Encrypt production and staging, Google, GitHub, example.org. Keep the OpenSSL
transport wrapper where a peer needs more (other suites or groups) until the
native profile has broader interoperability tests, fuzzing and an independent
security review.

## Initial Trust 🐦‍🔥

**Definitions**

- `handshake` := the four records that start a session: client hello, hello
  retry (optional), server hello, client finish.
- `client hello` := record 1, initiator to responder: nonce, layout, tier,
  KEM public keys.
- `hello retry` := the responder's answer "send your hello again, with this
  cookie".
- `server hello` := record 2, responder to initiator: nonce, KEM answer, one
  sealed block.
- `client finish` := record 3, initiator to responder: one sealed block.
- `nonce` := 32 random bytes, fresh per record, never reused.
- `transcript` := every handshake field so far, in order, built the same way by
  both endpoints.
- `sealed block` := the sealed part of the server hello and of the client
  finish. It holds the identity proofs.
- `cookie` := a tag the responder computes over the initiator's address with a
  secret only the responder holds.
- `authority` := a key stack that signs certificates.
- `certificate` := subject name, public signing keys, validity window, serial,
  and one authority signature per authority slot.
- `pin` := a public signing key an endpoint received before the handshake.
- `authentication mode` := what an endpoint must show before the other one
  believes it. One of AM1A, AM1S, AM1P, AM1P+S.
- `AM1A` := mode "Authority": a certificate signed by a known authority.
- `AM1S` := mode "Signature": the other endpoint's pin.
- `AM1P` := mode "Pre-shared": a PSK and its name.
- `AM1P+S` := AM1P and AM1S at once; both must hold.
- `pre-shared mode` := AM1P or AM1P+S.
- `binder` := 32 bytes derived from the PSK that join the key schedule.
- `salt` := 32 random bytes in a pre-shared client hello, fresh per hello.
- `sealed hello` := a client hello whose KEM public keys are sealed (pre-shared
  modes only).
- `SK` := session key. 32 bytes a finished session hands to the NEXT
  handshake with the same endpoint. `SK = XHKDF(TK, "session key")`, see
  [FOMKE](#fomke) for TK. Code names: `ameSessionKey` returns it,
  `withAmeSessionKey` takes it, the hello flag is `usesSessionKey`.

The handshake decides two things at once: which keys both endpoints use, and
who the other endpoint is. It decides the second one privately: an observer
of every byte never learns who talks to whom.

```text
Authority
  +-> signs initiator certificate   (with its WHOLE algorithm stack)
  +-> signs responder certificate

Initiator                                           Responder
  |--- client hello: nonce, layout, KEM public keys ->|
  |       (no identity: there is no key yet)          |
  |       (pre-shared modes: KEM keys sealed)         |
  |                                                   |
  |<-- hello retry: cookie ---------------------------|   optional
  |--- client hello again, with the cookie ---------->|
  |                                                   |
  |<-- server hello: nonce, KEM answer, sealed block -|
  |       sealed block: responder certificate + proof |
  |                                                   |
  |--- client finish: sealed block ------------------>|
  |       initiator certificate, proof, transcript hash|
  +=============== equal epoch 1 =====================+
```

A sealed block (the sealed part of the server hello and of the client finish)
is sealed under a key both endpoints derive from the KEM answer and the
transcript (every handshake field so far). It exists from the server hello
onwards.

The cookie (a tag over the initiator's address) needs no memory on the
responder: when the cookie comes back, the responder computes it again. An
initiator that cannot receive at its claimed address never gets a matching
cookie. The costly work, key encapsulation and signature checks, therefore
runs only for an endpoint that is really there.

An epoch (numbered key generation) is returned only after all of this holds:
every authority signature (one per authority slot, not only the first), the
certificate serial against the revocation list, the validity window, the local
clock near enough to that window, the other endpoint's proof over the
transcript, the exact layout and initial tier, the KEM exchange, and the final
transcript hash.

### Four authentication modes ꒰ঌ ໒꒱

The picture above shows AM1A (authority certificate). All four modes send the
same four records with the same fields. Two things differ: the content of the
two sealed blocks, and, in the pre-shared modes (AM1P, AM1P+S), the KEM public
keys of the client hello, which are sealed too.

The mode is chosen once, by building one `AmeAuthentication`. Every handshake
step reads that same object. The names follow one pattern: **AM1** + the
letter of what an endpoint holds in advance.

| mode | held in advance | content of the sealed blocks | client hello KEM keys | needs a PKI |
|---|---|---|---|---|
| **AM1A** | an **A**uthority's public keys | certificate + one signature per slot | unencrypted | yes |
| **AM1S** | the other endpoint's **S**ignature key (pin) | certificate + one signature per slot | unencrypted | no |
| **AM1P** | a **P**SK (pre-shared key) and its name | the name + one PSK (pre-shared key) tag | sealed | no |
| **AM1P+S** | both of the above | name + PSK tag, THEN certificate + signatures | sealed | no |

`PKI` := public key infrastructure, a set of authorities.

```nim
# AM1A -- an authority vouches for the other endpoint
var auth = initAmeCertificateAuthentication(root)

# AM1S -- the other endpoint's pin was handed over in advance
var auth = initAmePinnedAuthentication(pinnedPeerIdentity(theirKey))

# AM1P -- a PSK was handed over in advance
var auth = initAmePskAuthentication("site-a", pskBytes)

# AM1P+S -- a PSK AND the other endpoint's pin
var auth = initAmePskPinnedAuthentication("site-a", pskBytes,
  pinnedPeerIdentity(theirKey))
```

That one object goes to every call. No other call is told the mode:

```nim
var hello  = beginAmeHandshake(sessionId, layout, tier, a = auth)
var server = answerAmeHandshake(hello.hello, supportedPaths, auth, cert, key)
var client = finishAmeHandshake(hello, server.value.serverHello, auth, cert,
  key, nowUnix)
var done   = acceptAmeHandshake(server.value, client.finish, nowUnix)
```

`acceptAmeHandshake` takes no `auth`. It uses the `auth` that
`answerAmeHandshake` matched to the hello and stored in `server.value`. The
two responder steps can therefore never run with different secrets.

`cert` and `key` are this endpoint's own certificate and signing key. **AM1P
(PSK only) uses neither**; an endpoint with only a PSK (pre-shared key) holds
no signing key:

```nim
var server = answerAmeHandshake(hello.hello, supportedPaths, auth)
var client = finishAmeHandshake(hello, server.value.serverHello, auth)
var done   = acceptAmeHandshake(server.value, client.finish)
```

#### Which mode protects against what

```text
mode     proof                          someone who STEALS it can ...
-------  -----------------------------  -----------------------------------
AM1A     "an authority vouched for me"  whatever the authority will sign
AM1S     "I own this pinned key"        pretend to be that one endpoint
AM1P     "I know the PSK"               pretend to be EITHER endpoint
AM1P+S   both of the above              needs to steal BOTH

against a quantum computer:  AM1P  >  AM1S (post-quantum signatures)  >  AM1A
against a stolen device:     AM1S  >  AM1A  >  AM1P
for first contact:           AM1A  (the others need earlier setup)
```

AM1P+S (PSK and pin) needs both proofs. Neither replaces the other:

```text
PSK stolen, signing key safe             -> still secure
signatures broken, PSK safe              -> still secure
both lost                                -> broken
```

It costs one signature and one verification per endpoint, once per handshake.
Rotations (switches to the next epoch) inside an AM1P+S session are signed, as
in AM1S.

#### The sealed hello (pre-shared modes)

In the pre-shared modes the KEM public keys of the client hello are never
unencrypted. They are sealed under a key derived from the PSK and the salt:

```text
key  = XHKDF( PSK ‖ SK if present,  salt,
                "AME-AM1P-HELLO-v1" + PSK name + every unencrypted hello field )
seal = the session's own tier AEAD (encryption + one tag): every switched-on cipher, every
       switched-on MAC -- the same masks every later frame uses
```

The salt (32 random bytes, fresh per hello) is required. The PSK is the same
for every hello. Without the salt, two hellos would be sealed with one
keystream, and XOR of the two ciphertexts would reveal both. The tag of the
sealed hello covers every unencrypted field, including the mode byte and the
salt. A responder with a different PSK cannot open the hello, and refuses it
before any KEM work:

```text
-> "client hello did not open under the shared secret"
```

#### What AM1P proves ʚ♡ɞ

Two separate things come from the one PSK.

**1. A proof: each endpoint learns who the other one is.** A tag over the
transcript. A direction byte sits inside the tagged bytes, so the responder's
proof never passes as the initiator's.

```text
responder proves:  tag( PSK, "responder" | name | transcript so far )
initiator proves:  tag( PSK, "initiator" | name | hash of the whole transcript )
```

**2. The binder: the keys depend on the PSK too.** The proof says who talks;
it adds nothing to the keys. So AM1P also derives the binder (32 bytes from
the PSK) and adds it to the key schedule next to the KEM results:

```text
AM1A / AM1S   :  keys <- [ KEM slot 0 | KEM slot 1 | ... ]
AM1P / AM1P+S :  keys <- [ KEM slot 0 | KEM slot 1 | ... | binder ]
```

Row 2: an attacker who breaks **every** KEM slot still cannot open a
pre-shared sealed block, because the binder (the PSK's key-schedule input) is
missing. The PSK itself never enters the derivation; only the binder does. A
key block recovered later says nothing about a PSK that many sessions reuse.

#### The session key: from one session to the next ⟡

The SK is NOT the key FOMKE uses for its own rotations (the epoch key, EK),
though both come from the same tight key: the SK gets stored, the EK never
leaves one call. See FOMKE, "Why EK and SK are two keys, not one".

When a session ends, both endpoints can keep the SK (session key, 32 bytes
from the old session). The next pre-shared handshake with the same endpoint
takes it as a second key next to the PSK:

```nim
# session 1 is running
var kept = ameSessionKey(session)        # the SK, equal on both endpoints

# later, session 2
var auth = initAmePskAuthentication("site-a", pskBytes).withAmeSessionKey(kept)
```

With it, the sealed hello, both proofs and the binder all take `PSK ‖ SK` (SK:
the session key) as their key. **A stolen PSK alone no longer opens the next
hello.**

Both endpoints must agree whether the SK was used. The client hello carries
one flag byte for that, unencrypted and covered by the tag of the sealed
hello. The responder decides what it accepts:

```text
hello flag   responder holds an SK  required   outcome
----------   --------------------   --------   ----------------------------------
1            yes                    any        use it
1            no                     any        refuse: nothing to match it with
0            any                    yes        refuse: no fallback without notice
0            yes                    no         PSK only -- and the flag shows it
0            no                     no         PSK only
```

`withAmeSessionKey(kept, required = true)` stops an attacker from forcing both
endpoints back to PSK only by breaking one handshake on purpose. Set it to
`false` only while an endpoint may have lost its SK, for example after a
restore from backup.

**What an SK is bound to.** Think of it as a cookie that both endpoints hold
and that changes with every session -- closer to a rotating refresh token
than to a fixed cookie:

```text
  session 1   PSK            -> hands out SK1
  session 2   PSK + SK1      -> hands out SK2      (SK1 is now worthless)
  session 3   PSK + SK2      -> hands out SK3
```

It is bound to the PSK PAIR -- the PSK name on both endpoints -- not to a
public key. Bifrost does not store it: the program keeps the latest SK under
the PSK name, on both endpoints. (AM1P+S adds a pinned public key on top;
the SK is still kept per PSK name.)

**The same client from another machine.** That machine has the PSK, but not
the latest SK:

```text
                            responder: required = false   required = true
  ------------------------  ----------------------------  -----------------
  no SK at all              PSK only -- the hello flag    refused
                            shows it
  an older SK (a copy, a    refused: "client hello did    refused (same)
  backup)                   not open under the shared
                            secret"
```

That is the point of the SK: a copy of the PSK alone is no longer enough;
the endpoint that ran the last session is.

**A copy shows itself.** If someone copies a device's storage (PSK + SK) and
connects first, the SK moves on, and the real device -- now holding the old
one -- is refused. The reverse is just as true: after the real device's next
session, the copy is worthless. Either way someone gets refused, and that is
the moment to look.

**Several devices for one user.** Give each device its OWN PSK name, so each
has its own SK chain. Two devices sharing one PSK name and one SK would keep
moving the SK away from each other, and one of them would always be refused.

#### Proving an in-session request

Every request after the handshake (one more KEM exchange, a change of
algorithms) is an offer and a reply. The request names in its proof byte
how both are proved:

```text
proof byte  name            what proves it                          modes
----------  --------------  --------------------------------------  -----------
0           frame           the frame tag alone; the offer and      all
            DEFAULT         reply carry no proof bytes
1           signatures      the frame tag, plus one signature per   AM1A, AM1S,
                            switched-on signature slot              AM1P+S
```

Def. (frame tag): the keyed hash at the end of every sealed frame. Its key
comes from that message's ratchet step, which only the two ends can make.
Offers and replies only ever travel inside such frames:

```text
┌──────────────── control frame (ratchet-sealed) ─────────────────┐
│ index | encrypted: [ offer | signatures: none ] | frame tag     │
└─────────────────────────────────────────────────────────────────┘
                                                      ▲
                             a frame that opens was sent by the other end
```

A second keyed hash inside the offer would prove the same thing a second
time, so there is none. An offer with proof byte 0 that still carries proof
bytes is refused. Signatures add something the frame tag cannot: proof tied
to a long-term identity key rather than the shared session secret.

Signatures are used when a request asks for them
(`ameAddExchangeRequest(S, [..], signed = true)`) or when
`ameSignedExchanges = true` in `[runtime.ame]`. That side then signs every
request it sends and denies every unsigned one. An AM1P session has no
signature keys, so a signed request there is refused before it is sent.

Either way the request travels **encrypted**: offers and replies are control
frames, sealed by the session's ratchet like any message. The KEM public keys
and ciphertexts inside are never readable on the wire.

#### A mode mismatch

The client hello names its mode. The mode byte is covered by the transcript
and, in the pre-shared modes, by the tag of the sealed hello. A responder that
runs another mode **refuses** the hello before any key work:

```text
initiator asks for AM1A, responder runs AM1P
  -> "client asked for an authentication mode this side does not run"
```

The responder checks the mode; it does not copy it back. Copying would let the
initiator choose which checks the responder runs. The same rule prevents a
downgrade: each endpoint sets its mode locally and never takes the other
endpoint's choice.

### What each record shows

| | client hello | server hello | client finish |
|---|---|---|---|
| sender identity | not stated | sealed | sealed |
| unencrypted to an observer | AM1A/AM1S: everything. AM1P, AM1P+S: nonce, layout, tier, salt; the KEM keys are sealed | nonce + KEM answer | nothing |
| costs the responder real work | no (cookie first) | yes | yes |
| authenticated | AM1A/AM1S: no, nothing to authenticate it with yet. AM1P, AM1P+S: yes, by the tag of the sealed hello | yes | yes |

In AM1A and AM1S the client hello has no key to authenticate it with. The
cookie in front of the costly work exists for that reason.

### Revocation

**Definitions**

- `serial` := a number that names one certificate, not its holder.

Revoking a serial (certificate number) removes one certificate and leaves the
subject free to receive another one. Revoking by name would block the name for
ever.

```nim
var cert = issueAmeIdentityCertificate(authority, identity,
  serial = 11'u64, validFromUnix = 100'i64, validUntilUnix = 1000'i64)
var trust = verifyAmeIdentityCertificate(cert, root, nowUnix,
  revokedSerials = [7'u64, 9'u64])
```

### Running it over a socket

**Definitions**

- `policy` := `AmeResponderPolicy` or `AmeInitiatorPolicy`: what one endpoint
  accepts, independent of the carrier.

```nim
var auth = initAmeCertificateAuthentication(root)
var server = initAmeResponderPolicy(supportedPaths, auth, serverCert, serverKey)
var outcome = ameTcpServerHandshake(sock, server, remoteAddr, nowUnix)
if outcome.ok:
  discard sealAmeFrame(outcome.connection, acrTcp, payload)
```

```nim
var client = initAmeInitiatorPolicy(layout, tier, auth, clientCert, clientKey)
var outcome = ameTcpClientHandshake(sock, client, sessionId = 1'u64,
  nowUnix = nowUnix)
```

The same policy (what one endpoint accepts) drives the DAC carrier. Only the
driver changes:

```nim
var done = ameDacServerHandshake(sock, server, nowUnix)
if done.outcome.ok:
  sendDacFrameBytes(sock, done.remote,
    sealAmeFrame(done.outcome.connection, acrDac, payload))
```

```nim
var outcome = ameDacClientHandshake(sock, peer, client, sessionId = 1'u64,
  nowUnix = nowUnix)
```

On UDP, the initiator sends an address probe before building its key offer.
The responder sends back a cookie tied to that endpoint and session ID and
keeps no state for the probe. The reply is smaller than the probe. Keep
`requireCookie` on for reachable responders. Cookie-required UDP responders
and their clients must be upgraded together.

With DAC handshake packages, the client places the 40-byte cookie on every
hello and finish shard. The responder checks it before reserving space for
the record. The source address includes the port, so a client whose endpoint
changes during the handshake must start with a new probe. For an authenticated
peer routed through Nebel, the route's peer ID is used as the source.

`nowUnix` comes from the caller on purpose. A library that reads an unset
system clock and judges certificates by it is worse than one that makes the
caller name the time source.

### One walk, many carriers

**Definitions**

- `driver` := the one routine that walks the records in order:
  `driveAmeInitiator` and `driveAmeResponder` (ame/level3/handshake_driver.nim).
- `link` := how records travel. Any value that answers two calls:
  `sendAmeHandshakeRecord(link, frame, cookie)` and
  `receiveAmeHandshakeRecord(link, wanted, sessionId, resend)`.
- `admission` := deciding whose hello is worth key work. It stays with the
  carrier, because a stream has one peer and a datagram socket has many.

```text
  link                  opens with   resends    admission
  --------------------  -----------  ---------  ------------------------------
  TCP (handshake_tcp)   a hello      never      hello, then retry if no cookie
  DAC (handshake_dac)   a probe      yes        stateless probe answers
  Nebel's link path     a probe      never      (client only; packages repair)
```

The step order lives in one file. A fix to it reaches every carrier, and a new
carrier writes a link (two calls), not a second walk. The four calls above
(`ameTcpServerHandshake`, ...) are those links plus their admission.

### One client for both carriers

**Definitions**

- `AmeClient` := one session plus its socket: `carrier`, `connection`,
  `socket`, `remote`, `tls` (tcp only).

```nim
var C: AmeClient = connectAmeClient(acrDac, peer, session)
C.send(payload)
var got: Answer[AmePacket] = C.receive(timeoutMs = 2000)
C.close()                     # closes the socket, erases the session keys
```

`wrapAmeClient(acrTcp, sock, session, remote)` takes a socket the caller
opened. A carrier left out with `-d:bifrostCarriers=` raises at connect, send
and receive.

A received datagram is `Answer[Datagram]`: `got.value.payload` and
`got.value.remote` when `got.ok`, `got.err` when nothing came.

## Secure Packages

**Definitions**

- `ASP` := AME secure package: one sealed blob for bytes that are stored or
  relayed.
- `manifest` := the first DAC word of a package: chunk count, size, digest.
- `padding` := filler bytes that round a payload up to whole 64-byte blocks.

```text
Sender
  plaintext -> optional compression -> AME seal (one tag)
            -> DAC chunks + parity over the SEALED bytes

Receiver
  chunks -> local one-loss recovery -> exact repair fallback
         -> BLAKE3 digest -> AME open -> bounded decode -> plaintext
```

Seal first, then cut and add repair data. The repair layer works on
ciphertext and needs no key. The one tag over the whole ASP (secure package)
is checked once, at the end, on the rebuilt bytes.

Compression is **off** by default. Compression before sealing leaks: the
ciphertext is as long as the compressed input, so its length shows how well
the plaintext compressed. An attacker who can place their own text next to a
secret sees a shorter result when the two match. Switch compression on by
name, and only when no part of the payload is under an attacker's influence.

Compression on means padding (filler up to whole 64-byte blocks) on. Before
sealing, the envelope is rounded up to whole 64-byte blocks, and the last
filler byte counts the filler bytes:

```text
  compressed (5 bytes)             padded to one 64-byte block
  +---+---+---+---+---+            +---+---+---+---+---+-----------+----+
  | h | e | l | l | o |    -->     | h | e | l | l | o | 0 0 ... 0 | 59 |
  +---+---+---+---+---+            +---+---+---+---+---+-----------+----+
                                     \_____ 5 _____/ \____ 59 filler ___/
```

There is always filler (a 64-byte payload becomes 128), so the last byte is
never data. Padding (the filler) reduces the length leak to 64-byte steps; it
does not remove it. `paddedAmeCompressionPolicy()` gives padding without
compression, for a package whose size alone would reveal its content.

```nim
var plan = planAmeSecurePackage(senderAuth, packageId, plaintext,
  dacDefaultsFor(dscCleanLan), compressedAmeCompressionPolicy())
var incoming = initDacPackageReceiver(plan.package.manifest)

for chunk in plan.package.chunks:
  incoming.acceptDacPackageChunk(chunk)

var restored = finishAmeSecurePackage(receiverAuth, incoming, plan.compression)
```

The caller sends the manifest (chunk count, size, digest), chunks, repair
hints, repair chunks and commit with its own socket or event loop. Protocol
state is deterministic and testable without a network.

## AME

**Definitions**

- `exchange mask` := the KEM mask of one rotation: which KEM slots run a new
  KEM exchange. On the wire it travels as the list of those slots' KEM ids.
- `rekeyMask` := in the tier-path API, the already-on KEM slots that run one
  more exchange at an automatic step.
- `offer` := rotation record 1: the requester's KEM public keys and target
  tier.
- `reply` := rotation record 2: the KEM answer.
- `epoch-ready` := rotation record 3: the first frame of the new epoch.
- `transcript salt` := a hash of the handshake transcript, fixed per epoch,
  mixed into every traffic key.
- `stack` := per KEM slot, the one-way image of every KEM secret that slot has
  ever produced, with the binder underneath.
- `stack depth` := how many KEM exchanges a stack holds.

AME (Adaptive Message Encryption) exchanges exact, ordered algorithm lists,
not named security levels.

| family | identifier | slots | selection |
|---|---:|---:|---:|
| KEM | 8 bit | 8 | exchange mask |
| cipher | 4 bit | 8 | tier mask |
| MAC | 4 bit | 8 | tier mask |
| hash | 4 bit | 8 | tier mask |
| signature | 4 bit | 8 | tier mask |
| KDF | 4 bit | 8 | tier mask |

Every list in a layout is kept in **wire-id order**, however it was
written, and a layout arriving out of that order is refused. So bit `n` of a
mask always means "the n-th algorithm in wire-id order" on both ends, and
KEM secrets always reach the key schedule in that order:

```text
  written    [X25519 0x0F, FireSaber 0x01, X25519 0x0F]
  kept       [FireSaber 0x01, X25519 0x0F, X25519 0x0F]
  mask bit   1000_0000 = FireSaber   0100_0000 = first X25519
```

Repeated KEM entries are independent slots, each with its own keypair and
its own secret. Setting the bit of a switched-off slot adds it; setting the
bit of a switched-on slot runs it again. Other switched-on slots stay on.

A client's layout is accepted when it **fits inside** one the server offers:
every algorithm it lists is offered too, as often. The session then runs the
client's layout. Anything else is refused; there is no substitution.

```text
  server offers  [LightSaber, ML-KEM-768, X25519]
  client sends   [LightSaber, X25519]    accepted, the session runs this
  client sends   [FireSaber, X25519]     refused: FireSaber is not offered
```

### Asking for a change -- either side, any time 🌿

Either endpoint may ask for one more KEM exchange (new key material) or to
switch any algorithm on or off
(KEMs, ciphers, MACs, hashes, signatures, KDFs -- and with the KDFs,
XHKDF's branches). The other endpoint answers with a reply or a deny. The
switch happens for both at the same point: the epoch-ready frame.

```text
  requester                                   responder
    |--- request (offer) ----------------------->|
    |    sends NOTHING else now                  |  meets my minimum?
    |<-- reply ----------------------------------|  yes: stages the switch,
    |--- epoch-ready = first NEW message ------->|       sends nothing until
    |    new ciphers, MACs, KDF branches         |       this arrives
    |                                            |  both now switched
  or
    |<-- deny (reason) --------------------------|  no: nothing changes
    |    back to sending, on the OLD algorithms  |
```

**Why the requester waits.** Anything it sent between request and answer
would be sealed with the old algorithms or the new ones, and which of the
two the peer expects is only settled by the answer. So `sealAme*Frame`
refuses to send while a request is out (error: "AME waits for the answer to
its exchange request..."), and a responder that replied refuses until
epoch-ready has arrived.

**The minimum.** `ameMinPqKems` (runtime config, default 1) is the fewest
post-quantum KEMs a selection must keep on. It applies to a client's hello,
to a request this side sends, and to a request it receives -- which is then
answered with a deny, not dropped, so the requester never waits forever.
Running fewer exchanges never weakens the keys: every old secret stays in the
stacks and in FOMKE's tight key. It only weakens how well a rotation heals
after a compromise.

**Asking by name.**

```nim
# switch Gimli on as a second cipher, GimliXof as a second KDF
var t = ameSelection(S, ciphers = [acaXChaCha20, acaGimli],
                        kdfs = [akfaBlake3, akfaGimliXof])
frame = beginAmeExchangeFrame(S, acrTcp, ameChangeRequest(S, t))

# one more LightSaber exchange: new key material, nothing else changes
frame = beginAmeExchangeFrame(S, acrTcp, ameAddExchangeRequest(S, [akaLightSaber]))

# the same, also proved with signatures
frame = beginAmeExchangeFrame(S, acrTcp,
  ameAddExchangeRequest(S, [akaLightSaber], signed = true))

# on the requester, when the answer arrives:
ready = finishAmeExchangeFrame(S, acrTcp, answer)   # empty = denied
if ready.len == 0: echo S.lastExchangeDenial   # why
```

A family left out of `ameSelection` keeps its current selection. Naming an
algorithm twice selects two instances of it. A KEM the change newly
switches on always runs an exchange; `exchanges = [..]` adds more.

**Adding, not replacing.** One more exchange never throws old key material
away. Its secret is ADDED to that KEM's stack, which already holds a one-way
image of every secret the KEM produced before, and the new epoch's FOMKE keys
come from FOMKE's epoch key (EK) plus all stacks. Only old MESSAGE keys are
erased (forward secrecy). A fresh start with none of the old secrets is a new
handshake.

```text
  stack(LightSaber)   = image of every LightSaber secret so far
  one more exchange   -> stack' = image of (stack, fresh secret)
  EK + all stacks -> XHKDF -> new FOMKE keys
```

**The request on the wire.** The KEMs that run an exchange travel as their
one-byte ids, not as bit positions:

```text
  tier id (u32 LE) | 6 masks | n | id 1 .. id n | proof | tag len | padding
  4                  6         1   n              1       1         1

  "one more LightSaber"        n = 1   0B
  "both X25519 instances"      n = 2   0F 0F
```

Both ends turn the ids back into slots with one rule, so both always feed
the same stacks: each id takes an instance of that KEM that the target
switches on -- one being switched on NOW first (it has no secret yet), then
the lowest one already on. Naming a KEM more often than the target has it on
is refused.

The session's tier path (see triggers) still schedules AUTOMATIC steps, but
it no longer limits what either side may ask for.

### One rotation at a time

Only one rotation (switch to the next epoch) may be in progress, counting
both directions. When both endpoints start one at the same moment, the roles
decide:

```text
  initiator A                       responder B
  ------------                      ------------
  begin  -> offer A  -------------> B discards its own offer, answers A
  offer B <------------------------ begin  -> offer B
  refuse offer B (A keeps its own)

  result: both endpoints follow A's rotation: one epoch, one key set
```

Without this rule both endpoints would reach the same epoch number with
different keys, and every later frame would fail its tag.
`beginAmeSessionExchange` refuses to start while a candidate epoch from the
other endpoint is pending. `answerAmeSessionExchange` refuses an offer while
the local endpoint is the initiator with its own offer outstanding.

### Rotation with and without a new KEM exchange

A tier change always rotates the epoch and always changes every traffic key,
because each epoch mixes in a new transcript salt (hash of the transcript).
Whether the rotation runs a **new KEM exchange** is a separate choice, and it
is the one that matters:

```text
  traffic keys change    every rotation, from the new transcript salt
  KEM runs again         only for the slots in the exchange mask
  stack grows            only for the slots in the exchange mask
```

**Default: every slot that was switched on runs again.**

```nim
requestAmeTier(session, tierId)              # new KEM for every switched-on slot
requestAmeTier(session, tierId, 0)           # no new KEM for switched-on slots
requestAmeTier(session, tierId, 0b0100_0000) # new KEM for slot 1 only
```

```text
  current kem 1000_0000 -> target kem 1100_0000   default -> mask 1100_0000
      both slots run a KEM; both stacks grow by one

  current kem 1000_0000 -> target kem 1100_0000   mask 0  -> mask 0100_0000
      only the ADDED slot runs a KEM; the stack of slot 0 stays as it was

  current kem 1000_0000 -> target kem 1000_0000   mask 0  -> mask 0000_0000
      traffic keys change, nothing else does
```

The default was once the other way round. A rotation without a new KEM
exchange still changes every traffic key, so it looks like work was done. It
was not: an attacker who holds the current KEM secrets keeps reading, and no
stack grows. The costly, real rotation now happens by default; the cheap one
must be asked for with `rekeyMask = 0`.

Asking for the tier already in force is allowed. It is the ordinary way to
grow the stacks without changing anything else.

**Triggered rotations do the same.** A rotation triggered by transferred bytes
or elapsed time runs a new KEM exchange for every switched-on slot too.

> 💸 **Cost.** A KEM exchange carries one public key and one ciphertext per
> slot. For X25519, Saber, ML-KEM and NTRU that is one or two kilobytes per
> slot (and 3.7–12 KB for the larger 2x/4x NTRU-1229, ML-KEM-2048/4096 and
> Saber-8/16 sets). HQC-5 needs about **21 KB** per slot, FrodoKEM-1344 about
> **43 KB**, FrodoKEM-2688 about **86 KB**, FrodoKEM-5376 and FrodoKEM-2688-S512
> (64-byte shared secret) about **172 KB**, and FrodoKEM-5376-S512 about **345 KB**,
> and the default sends them again on every rotation. On a metered or thin link, pass a
> smaller `rekeyMask`, or `0`, and accept that those stacks stop growing. The
> choice is per rotation.

### The stack: every KEM exchange builds on the one before ⟡

A KEM slot does not hold only its latest secret. It holds the stack (the
one-way image of all its secrets).

```text
  first exchange   stack = H( binder, slot, algorithm, 1, secret1 )
  rotation         stack = H( H(stack), binder, slot, algorithm, 2, secret2 )
  rotation         stack = H( H(stack), binder, slot, algorithm, 3, secret3 )
```

`H` := the tier's hash overlay: every switched-on hash slot, outputs XORed
together. Breaking one hash primitive is not enough.

Before the stack, a slot kept only its latest secret:

```text
  epoch 1   key = KDF( ... secret1 ... )
  epoch 2   key = KDF( ... secret2 ... )      secret1 erased, and irrelevant
```

An attacker with `secret2` alone read epoch 2. Now the key depends on the
whole stack (image of all secrets):

```text
  to read epoch 3 an attacker needs
    secret3   AND   secret2   AND   secret1   AND   the binder
```

Each rotation adds a term. No rotation removes one.

**Forward secrecy is unchanged.** The old stack is erased when the new one is
built, and the new one is a one-way image of the old one. A device seized
today still cannot read yesterday.

**The PSK joins every stack.** In the pre-shared modes both endpoints hold a
PSK. The binder derived from it enters every slot's stack, on the first KEM
exchange and on every rotation:

```nim
## Both endpoints hold the same binder, and it is not the PSK.
check clientDone.auth.exchangeBinder == serverDone.auth.exchangeBinder
check clientDone.auth.exchangeBinder != secret
```

The binder is derived from the PSK, the SK if present, and the finished
transcript, under its own label. It is NOT the key that proves in-session
requests (that one comes from the current epoch, see "Proving an in-session
request").
One secret with two jobs is how a proof about one job silently stops holding
for the other.

AM1A and AM1S have an empty binder. They have no PSK, and a binder built from
unencrypted values would protect nothing.

**Growing the stacks on purpose.** Ask for the tier already in force, as
often as the traffic is worth. Each switched-on KEM slot runs again, and each
stack grows by one:

```text
  for each rotation:

    requestAmeTier(session, session.auth.current.tier.tierId)
        ^ no mask needed: the default is every switched-on slot

    beginAmeSessionExchange   ->  offer   ->  answerAmeSessionExchange
    finishAmeSessionExchange  <-  reply   <-
    confirmAmeSessionExchange <-> epoch-ready

    every stack of the tier is now one deeper
```

One round trip per rotation. Neither endpoint can grow a stack alone: the new
term comes from a KEM exchange both endpoints ran.

```nim
## The stack depth, read from the session.
echo ameSessionStackDepth(session)
```

It reports the **smallest** stack depth (KEM exchanges per stack) among the
tier's slots, because an attacker chooses which slot to attack.

**Adding an algorithm lowers the number.** A rotation onto a tier with a new
KEM slot grows every existing stack and adds a new slot at depth 1, so the
session reads 1. Nothing is lost; there is a shallower target now. Rotating
again on the same tier raises it.

> ⚠️ Stack depth grows only with a new KEM exchange. `rekeyMask = 0` gives new
> traffic keys without a KEM exchange, and grows nothing: hashing a value
> again is as easy for an attacker as for an endpoint.

## What DAC decides ꒰ঌ ໒꒱

**Definitions**

- `parameter setter` := the part of DAC that maps path measurements to a path
  lane. Arithmetic only, no socket.
- `transport` := the part of DAC that acts on those numbers: the link loop,
  chunking, receipt bookkeeping, repair. It has a socket and state.
- `receipt` := an AckRange word: "these chunks arrived".
- `receipt mode` := when a receiver sends receipts (`ackMode`).
- `not measured` := the value 0 in a PathStats field (except loss ppm).

```text
  DacPathStats          loss ppm, rtt, jitter, reorder depth,
                        mtu hint, queue ms, credit hint
        |               0 MEANS "NOT MEASURED", never "measured 0".
        |               Only loss ppm is exempt. A rule whose input is
        |               not measured is skipped.
        |
  recommendDacPathFromStats     moves ONE step toward a target, never jumps
        |
  DacPathLane           clean · superClean · mobile · thin ·
                        lossy · blockedUdp · recovery
        |
  dacDefaultsFor(scenario)
        |
  DacScenarioDefaults   chunkBytes      size of one chunk
                        dataShards      chunks per repair group
                        parityShards    repair data per group
                        repairMode      none | xor | reedSolomon | tcpExact
                        ackBatchChunks  chunks per receipt
                        ackMaxDelayMs   longest wait before a receipt
                        repairWaitMs    wait before rebuilding
                        repairRounds    rebuild attempts
```

`rtt` := round-trip time. `mtu` := maximum transmission unit, the largest
datagram a path carries. `ppm` := parts per million.

### The scenario table

Twelve rows, one enum, one table. Several scenarios share one path lane on
purpose: bad signal, heavy loss, jitter and an unstable path are all
`dplLossyPath` and differ in parity.

```nim
var d = dacDefaultsFor(dscCleanLan)          # 1200-byte chunks, 32D + 1P
var e = dacDefaultsFor(dscHeavyLoss)         # 512-byte chunks, 12D + 6P
var f = dacDefaultsFor(dscWeakRecovery)      # fixes its own transfer class
```

Heavy loss gets the **small** receipt batch: every chunk without a receipt is
state the sender cannot release yet. Long deadlines are for battery radios,
where a wake-up costs more than bandwidth.

### Receipt modes ꒰ঌ ໒꒱

`ackMode` is the receipt mode (when a receiver sends receipts). It is a
behaviour, not a size:

| mode | sends a receipt | use |
|---|---|---|
| `damSilent` | never | a sent byte costs more than a wasted parity shard |
| `damNackOnly` | only when a chunk is really missing | a metered link |
| `damBatch` | on the count or the deadline | the ordinary case |
| `damExplicit` | for every chunk | lowest latency, most receipts |
| `damVerified` | like batch, plus "I have committed N packages" | a path so bad the commit itself may be lost |

A `PackageCommit` is one datagram and can be lost. A `damVerified` receiver
puts its commit count in **every** receipt (AckRange word), so the sender
learns the package arrived even when the commit is lost:

```text
  receiver commits package 1          its count goes 0 -> 1
        |
  every receipt from now on says 1
        |
  sender started this package when the count read 0
        -> the count CHANGED -> the receiver committed a package
        -> with one package in flight, that is this one
        -> release it
```

Every other mode reports 0, which a sender reads as "this receiver does not
report commits", never as "this receiver committed nothing".

**The receipt ends with the package.** The receipt window slides over arrived
chunks only and never past a hole: a position below the window base could
never be reported again. The window belongs to ONE package, and it once
outlived it:

```text
  base                    the package is complete, and yet
   |  X  .  X  X          pending = 2, so a receipt is still due
         ^                -> a receipt every ackMaxDelayMs
         the hole that       -> the window does not slide
         parity filled       -> so it repeats, for ever
```

Every delivery rebuilt from parity ended like that. The link sent about ten
sealed receipts per second to an endpoint that had stopped listening, and
each one made the link look alive, so its relay slot was never reclaimed.

One last receipt still goes out, in `damVerified` only: that mode's receipt
carries the commit count a sender needs when the commit word is lost. The
other four modes have just sent a commit.

### The top path lane is configured, never measured ⌜guide⌟

`dplSuperCleanPath` (32 KB chunks, no repair) is **configuration only**.
Promotion needs an mtu hint of 4096 or more, and a receiver reports the chunk
size that got through. On the clean path lane a sender sends 1200-byte
chunks, so 1200 is all a receiver ever sees. Small chunks never reveal a
32 KB path.

```nim
## Ask for it when both machines share a rack or a switch.
var d = dacDefaultsFor(dscSameRoom)      # dplSuperCleanPath
```

Adaptation still moves *down* from it as soon as the path disagrees.

### A zero means "not measured" ⌜guide⌟

Every rule above is arithmetic on numbers the other endpoint sent. A field
that was not measured but reads as a measurement makes the arithmetic wrong in
whichever direction that field points. This happened: `creditHint` was not
filled, the first rule reads `creditHint <= 32` as "the receiver is out of
buffer", and so **every** report said so:

```text
  a perfect LAN, one package at a time

  clean  ->  mobile  ->  thin  ->  lossy  ->  recovery
     1          2         3         4          and stays there

  chunks 1200 -> 512 bytes, parity none -> six-way Reed-Solomon,
  receipt batch 64 -> 4, reason given: "receiver pressure"
```

**A number that describes the sender's own behaviour is not a measurement of
the path.** DAC shuffles its chunks on purpose, so chunk order describes the
sender, not the wire. Reorder depth read from chunk ids means nothing, and
neither does a hole in a receipt batch. Both are handled in
`src/protocols/dac/README.md`.

### How AME reaches DAC ʚ♡ɞ

A session records its path lane and returns the whole parameter row:

```nim
var d = ameSessionPathDefaults(connection)
var plan = planAmeSecurePackage(connection, packageId, payload)
```

Prefer the second call. The older overload takes a `DacScenarioDefaults` the
caller must keep equal to the session's by hand, and nothing checks it.

### The line DAC must not cross ₊˚⊹♡

> Chunk size, repair strength, receipt batching and timeouts follow the link.
> **The switched-on algorithms, the tag length and the padding policy do not.**

An attacker on the path can cause loss at will. If padding switched off on a
"thin" path lane, the attacker would cause loss and read message lengths,
which is exactly what padding hides. The same holds for a lower tier or a
shorter tag.

So AME rotations trigger on elapsed time, transferred MiB, or an explicit
call, and never on measured link conditions. A test checks it.

## FOMKE

**Definitions**

- `ISS` := initial shared secret. Every KEM secret of one KEM exchange, one per
  switched-on KEM slot.
- `LK1(i)`, `LK2(i)` := lane key of lane 1 / lane 2 at step i, 64 bytes each.
  Code name: `chainKey`.
- `TK(n)` := tight key of epoch n, 32 bytes. Never used for a message, nor as
  a key of its own: EK, JK and SK are derived from it when needed.
- `EK(n)` := epoch key, `XHKDF(TK(n), "FOMKE-EPOCH-KEY-v1", n)`. Made only
  inside a rotation, erased right after.
- `JK(n, lane, j)` := jump key number j of one lane,
  `XHKDF(TK(n), "FOMKE-JUMP-KEY-v1", n, lane, j)`. Made only to seal or
  check one jump, erased right after.
- `jump` := a proved message "the next message on my lane is number X". It
  moves a receiving lane past a gap wider than the reorder window.
- `MK(i)` := message key of message i on one lane, 32 bytes.
- `step` := one XHKDF call that turns LK(i) into LK(i+1) and MK(i).
- `key block` := the bytes one MK expands into: nonce, one key per switched-on
  cipher slot, one key per switched-on MAC slot.
- `held key` := an MK kept for a message that has not arrived yet, while later
  messages already did.
- `reorder cache` := the set of held keys of one session.
- `reorder window` := how far AHEAD of the next expected index a message may
  sit and still be opened. Moves with measured reordering.
- `reorder ceiling` := the largest reorder window, and the most held keys per
  lane. Fixed per session (`fomkeReorderCeiling`).
- `forward secrecy` := a device seized today cannot open earlier messages.

FOMKE (Forward-Only Message Key Extension) is **the** only protection of a
payload after the handshake. Nothing wraps it and nothing sits inside it: a
frame is sealed exactly once.

"Forward-only" means keys are derived forward, never backward. Once a key is
used, it and everything that could recreate it are erased. A device seized
today therefore opens no earlier message. ʕ•́ᴥ•̀ʔっ♡

### What exists, and when it is erased ⟡

This table is the whole memory story of FOMKE (forward-only message keys).
Every other step below only explains one row of it.

```text
value        size   created                      erased
-----------  -----  ---------------------------  ---------------------------------------
ISS          var.   KEM exchange                 right after the one XHKDF call
             (initial shared secret)
160-byte     160    that XHKDF call            right after LK1(0), LK2(0), TK(1) are
output                                           copied out of it (same call)
LK1(i)       64     step i-1 of lane 1           at step i of lane 1 (LK1(i+1) replaces it)
LK2(i)       64     step i-1 of lane 2           at step i of lane 2
MK(i)        32     step i                       sender: right after message i is sealed
                                                 receiver, message i arrives in order:
                                                   right after message i is opened
                                                 receiver, message i skipped (a later
                                                   message arrived first): kept as a held
                                                   key, see "held keys" below
TK(n)        32     start of epoch n             at the rotation to epoch n+1, when
                                                 TK(n+1) replaces it
EK(n)        32     inside the rotation          right after the rotation's XHKDF call
JK(n,l,j)    32     sealing / checking jump j    right after that one tag
key block    var.   from MK(i)                   right after message i is sealed / opened
```

Held keys (MKs of skipped messages) are erased at the FIRST of:

```text
  message i arrives          -> opened, then its held key is erased
  i falls more than the      -> erased: that message is lost, not late
    reorder ceiling behind
  the reorder cache is full  -> the OLDEST held key is erased to make room
  the package ends           -> the DAC relay erases what is still held
  the caller gives up        -> discardAmeSessionSkipped()
  a jump moves the lane      -> every held key of that lane is erased
  rotation                   -> every held key of the old epoch is erased
```

So after the first derivation the session holds, at any moment: LK1 and LK2
(lane keys, 64 bytes each), TK (tight key, 32 bytes, for the whole epoch), and at most
`reorder ceiling` held keys per lane (32 bytes each). The lane keys do NOT
wait for late messages: a lane key always steps forward at once, and only the
MKs (message keys) of the skipped positions are kept.

### Step 1: one derivation, three pieces

Every KEM secret of the handshake (the ISS, initial shared secret) goes
through **one** XHKDF call, together with the epoch number, the KEM list,
the layout, the tier and the transcript. The 160 output bytes are cut into
three pieces by position:

```text
ISS + transcript + layout + tier + epoch
                 │
              XHKDF  (one call, 160 bytes out)
                 │
┌───────────────────┬────────────────────┬────────────────────┐
│ LK1(0) bytes 0..63│ LK2(0) bytes 64..127│ TK(1) bytes 128..159│
└───────────────────┴────────────────────┴────────────────────┘
  lane 1 key          lane 2 key            tight key
```

The ISS (the KEM secrets) is erased. LK1, LK2 (the lane keys) and TK are copied into the
session state and **kept** (see the table above); the 160-byte scratch copy
is erased. There is no root key. A root key, derived first and then split
again, added one more secret and no separation: the one call already
separates the pieces by position.

Every switched-on KEM slot enters the call. A tier that names ML-KEM AND X25519
but derived from one of them would be a hybrid in name only.

TK (the tight key) is never used itself. Three keys are derived from it,
each under its own label, and each only at the moment it is needed:

```text
                 TK(n)
                   │
   ┌───────────────┼──────────────────┬──────────────────────┐
   ▼               ▼                  ▼                      │
 EK(n)           JK(n, lane, j)     SK                       │
 "epoch key"     "jump key"         "session key"            │
   │               │                  │                      │
   ▼               ▼                  ▼                      │
 1. the next     2. one lane jump   3. the next session:     │
    rotation:       (Step 8)           withAmeSessionKey(SK) │
    EK + new KEM                       on both endpoints     │
    ──▶ LK1|LK2|TK(n+1)                                      │
```

So a session holds ONE such key, not three. EK lives for one rotation, JK for
one jump check; both are erased straight after. One secret per job, under its
own label, is what keeps a proof about one job from leaking into another.

#### Why EK and SK are two keys, not one ⌜guide⌟

EK and SK look alike: both carry secret material FORWARD into a later key
derivation. They differ in where they go and, above all, in where they LIVE:

```text
          goes into                       lives where              for how long
  ------  ------------------------------  -----------------------  -------------------
  EK(n)   the rotation to epoch n+1,      memory, inside one call  one XHKDF call
          with the fresh KEM secrets
  SK      the NEXT session's handshake    handed to the program,   until the next
          (sealed hello + key schedule)   which must STORE it,     handshake: minutes,
                                          usually on disk          days, months
```

`ameSessionKey` may be called on a live session, at any epoch. Suppose EK and
SK were the same 32 bytes:

```text
  epoch 5   program saves SK to disk           SK = EK(5)
  epoch 5   rotation to epoch 6 runs           EK(5) + new KEM secrets -> epoch 6
  later     attacker copies the saved SK       now holds EK(5): one of the
                                               rotation's TWO inputs
```

The rotation promises that breaking epoch 6 needs BOTH the old secret AND the
new KEM result. With EK = SK, half of that would sit in a file. With two
labels, a stolen SK tells nothing about EK: both are one-way images of TK,
and neither can be computed from the other.

Keeping them apart costs nothing: neither is held. Both are derived from TK
when needed (one XHKDF call each) and erased. The only price is one more
label string.

TK (the tight key) is a one-way image of the epoch's secret. An attacker who
steals it cannot compute any lane key from it, so it opens no message. It
matters only together with the NEXT KEM secrets, which that attacker does not
have.

### Step 2: the steps

Each sent message moves the sender's lane one step. One XHKDF
call turns `LK(i)` into `LK(i+1)` and one 32-byte MK (message key) per
direction; the sender keeps the
MK of its own lane and erases the other:

```text
lane 1 (initiator -> responder)          lane 2 (responder -> initiator)

LK1(0) --XHKDF---> LK1(1) + MK1(0)      LK2(0) --XHKDF---> LK2(1) + MK2(0)
   X erased            |                    X erased            |
                       v                                        v
LK1(1) --XHKDF---> LK1(2) + MK1(1)      seal message 0 on lane 2
   X erased            |
                       v
              seal message 1 on lane 1
```

Every derivation input carries a version label, the lane, the epoch and the
index. No two positions in any lane produce the same bytes.

### Step 3: one key block per message

The 32-byte MK (message key) expands, in one XHKDF call, into the key block:

```text
[ nonce ][ key, cipher slot 0 ][ key, cipher slot 1 ][ MAC keys... ]
```

The nonce is at the front and **never travels**: both endpoints derive the
same key block from the same step. Each MK is used exactly once, so each nonce
is used exactly once, and a broken random generator cannot repeat a nonce.

### Step 4: seal

The payload is XORed through every switched-on cipher in turn. The tag is the
XOR of every switched-on MAC:

```text
plaintext --XOR slot 0--> --XOR slot 1--> ciphertext
                                             |
                        MAC slot 0 --> tag A +
                        MAC slot 1 --> tag B +--> XOR --> the one tag of the frame
```

Decryption is the same walk again (XOR is its own inverse). An attacker must
break **every** switched-on cipher; a forgery needs every switched-on MAC.

Seal = encrypt, then tag the ciphertext. A receiver checks the tag before it
decrypts, and never touches plaintext an attacker chose. The tag covers a
label, the layout, the tier, the tag length, the message's epoch, index and
lane, the AAD (the whole AME header), and the ciphertext.

The at-rest package sealer uses the same code (`ame/level1/tier_aead.nim`).

### A failed write never reuses a step ⚠️

"Each MK is used exactly once" must survive a failed send too. Sending is two
steps, and only the first may be undone:

```text
  1. seal    step n -> MK(n) -> key block n -> sealed frame
             nothing has left the machine          -> may be undone
  2. write   frame -> socket
             from the first byte on, an observer may hold it -> never undone
```

Undoing a write would seal the NEXT message with the same key block, and two
messages under one key and nonce leak their XOR:

```text
  C1 = "PAY 100€" XOR stream(n)     (partly written, then an error)
  C2 = "hello"    XOR stream(n)     (if step n were handed out again)
  C1 XOR C2 = "PAY 100€" XOR "hello"
```

So:

| failure | what happens |
|---|---|
| while sealing, before the first byte | undone; the ratchet is where it was |
| TCP write | step n stays used; the socket is closed; `AmeConnectionLost` is raised. A half-written stream cannot be read past, and TCP refuses a sequence gap. Reconnect with a new handshake. |
| DAC write | the sealed bytes are kept (`ameHasUnsentFrame(S)`); the next `sendAmeDac` writes **those exact bytes** first, then the new message. The same bytes again leak nothing. `discardAmeUnsentFrame(S)` gives them up: the receiver sees one lost message and steps past it (Step 5). |

The receiver never needs to guess: every message carries its index (the
FOMKE envelope), and the tag covers it.

### Step 5: open, all or nothing

The receiver never changes its live state for a message that fails. It copies
the state, steps the copy's lane up to the received index, checks the tag, and
only then replaces the live state with the copy. A forged message costs one
derivation and changes nothing: it cannot advance a lane or fill the reorder
cache (the held message keys).

```text
receive index 5, lane expects 3
  -> derive MK(3) and MK(4), keep them as held keys
  -> derive MK(5), open message 5

receive index 3 later            -> take the held key MK(3), open, erase it
receive index 3 again            -> no held key, no way backward -> refused
receive index 3 + window + 1     -> too far ahead -> refused
```

### Step 6: the reorder window

The reorder window (how far ahead a message may sit) bounds two costs.

Memory:

```text
  ceiling  4  ->  at most  4 held keys per lane  ->  128 bytes
  ceiling 16  ->  at most 16 held keys per lane  ->  512 bytes
  ceiling 64  ->  at most 64 held keys per lane  ->  2 kilobytes
```

Work: a message that claims a position `N` ahead makes the receiver derive
`N` MKs **before** its tag can be checked:

```text
  one forged datagram in
        |
        v
  N derivations                      <- paid before the tag is checked
        |
        v
  tag fails, everything discarded    <- paid for nothing
```

A wide window is therefore a wide amplifier. The window starts at 16 and
follows what the lane measures:

```text
  message at exactly the expected index   -> narrow, after 64 of them
  message N positions out of order        -> widen to 2N, at once
```

Widening happens on the **copy** of the state, which is kept only when the tag
matches. A forged message cannot widen the window. An honest endpoint on a
reordering path widens it within a few messages.

The window never exceeds the reorder ceiling (largest window, most held keys).
The ceiling is fixed per session and comes from the preset (`configs/*.toml`):

```toml
[runtime.fomke]
fomkeReorderCeiling = 64     # 4 .. 4096; held keys per lane, 32 B each
fomkeMaxJump = 4096          # 1 .. 1048576; furthest one proved jump moves a lane
```

On a datagram link DAC usually repairs loss first (parity or a repair
request), so the window rarely needs to be wide.

### Step 7: rotation

A rotation prepares candidate lanes for epoch `n+1` next to the live lanes of
epoch `n`, again with ONE XHKDF call:

```text
EK(n) + new KEM secrets + the FKU1 commit ──XHKDF──▶
    [ LK1(0) | LK2(0) | TK(n+1) | confirmation key ]    of epoch n+1
       64       64       32        32 bytes
```

EK(n) is derived from TK(n) for this call and erased after it. It keeps out
an attacker who saw only the new KEM exchange. The new KEM
secrets let a session recover from an earlier compromise, because the
attacker never saw them.

The live lane keys are **not** an input. They were once, and that bound the
new epoch to the exact index each lane had reached, a value both endpoints
agree on only after every message in flight has arrived. TK(n) is constant for
the whole epoch, so both endpoints always hold the same one.

Data is paused. The FKU1 commit must match: request id, epochs, target tier,
exchange mask, slot generations, both lane indices, and a confirmation tag
computed with the confirmation key above. Only then do the candidates (both
lane keys AND TK(n+1)) replace the live values in one step, and the tier
changes with them, and both jump counters start again at 0. The old lane
keys, TK(n) and every held key of epoch n are
erased. On any mismatch the candidates are erased and epoch `n` continues.

### Loss is not lateness ⌜guide⌟

Held keys exist so a late datagram still opens. The arriving message is what
removes its held key. A **lost** datagram never arrives: DAC sends the lost
CHUNK again inside a **new frame at a new index**, so the held key of the old
index waits for nothing:

```text
  frames 100..130 sealed and sent
        |
        +--> 104 and 117 are lost on the path
        |      their MKs are held keys now
        |
        +--> DAC sends those two chunks again as frames 131 and 132
               nothing ever claims 104 or 117 again
```

Without limits, the reorder cache fills with keys for messages that never
come; a session on a 2% loss path once stopped receiving **for good** within a
few hundred frames. Three rules run on their own:

```text
  too far behind    a held key more than the reorder ceiling behind the
                    lane is erased: that message is lost, not late.

  capped by the     the reorder cache holds at most the reorder ceiling of
  ceiling           keys per lane, not the reorder window, which moves.

  room is made,     a full reorder cache erases its OLDEST held key instead
  never refused     of refusing the message. Losing one key costs one
                    datagram the carrier sends again; refusing cost the
                    whole session.
```

The bound against an outsider is **unchanged**: a message further ahead than
the reorder window is still refused before any derivation.

The DAC relay erases every remaining held key **when a package ends**. From
that moment nothing outstanding can still arrive, and only the relay knows
that moment:

```text
  package completes or fails
        |
        v
  every chunk is either here or given up
        |
        v
  every remaining held key waits for nothing -- erase it
```

This matters twice: a rotation refuses to start while any held key exists, so
without this a long lossy session could never rotate.

**By hand.** A caller without the DAC relay, or one that knows a gap is lost:

```nim
if ameSessionSkippedMessages(connection) > 0:
  var gaveUp = discardAmeSessionSkipped(connection)
  echo "gave up on ", gaveUp, " message(s)"
```

Those held keys are erased. The messages behind them can never be opened
afterwards, even if the network delivers them later.

**The one refusal that remains, and its cure.** A burst of losses **wider
than the reorder window** is refused before its tag is checked, and a
refusal advances nothing, so every later message sits further ahead too.
Letting a gap that wide through unchecked is the amplifier a forged datagram
wants, so it stays refused -- and the lane is moved on by a proved JUMP
instead (Step 8).

It is rare. A soak hit it steadily until the SOCKET QUEUE was sized (the
bursts were the kernel emptying a full receive buffer, not path loss), then
never. See "The one socket setting a server must set" below. Narrowing never
goes below the number of held keys, so a lane with recent gaps does not
narrow itself into one.

### Step 8: the jump ⟡

Every message carries its index, so the receiver always sees where a
message claims to sit; it only refuses to step that far unchecked. The
SENDER of the lane can prove where it is, with a key the receiver checks in
one step -- no chain derivation first:

```text
  alice (sender of lane 1)                     bob (stuck at index 100)
  ------------------------                     ------------------------
                                               message 401 refused,
                                               "behind" (a hint only)
           ◀──── AME 0x15 jump ask ───────────  sealed on BOB'S lane 2,
                 [ "I am at 100" ]               which still works
  J = { epoch, lane 1, jump 0, next 402 }
  tag = BLAKE3-keyed(JK(n, lane 1, 0), J + AME header)
           ───── AME 0x16 jump ───────────────▶  JK from TK, check the tag
                                                 lane 1: 100 -> 402
                                                 held keys of lane 1 dropped
                                                 JK erased; next jump >= 1
  message 402 ────────────────────────────────▶  opens
```

The messages in between are given up; the carrier sends their content again
in new messages, as for any loss.

The jump frame, after the 26-byte AME header (kind `0x16`, class Control):

```text
  offset  size  field
  ------  ----  ----------------------------------------------------------
  0       4     epoch, u32 LE
  4       1     lane, the SENDER's (1 or 2)
  5       4     jump number j, u32 LE
  9       8     the next index on that lane, u64 LE
  17      32    tag = BLAKE3-keyed(JK(n, lane, j), "FOMKE-JUMP-v1" | epoch |
                lane | j | index | carrier byte + AME header)
```

**The jump key advances.** Each jump uses the next number j, and so a
different key. The receiver refuses any j below the next one it expects:

```text
  jump 0 accepted         -> bob now wants j >= 1
  jump 0 sent again       -> refused: "FOMKE jump was already used"
  jump 1 lost on the way  -> jump 2 arrives, accepted; bob wants j >= 3
```

Both numbers start again at 0 in every epoch (JK binds the epoch). A
checkpoint keeps them (state version 5).

**What a jump will not do.**

```text
  during a rotation             refused: the rotation fixed both lane indices
  further than fomkeMaxJump     refused before JK is derived; default 4096
                                positions, about 150 ms of key steps
                                (x86-64, release); past it, a new session
  move a lane backwards         a jump to where the lane already is changes
                                nothing but the expected number, and keeps
                                the held keys
```

**Using it.**

```nim
if not openAmeFrame(bob, acrDac, datagram).ok and ameSessionBehind(bob):
  send(alice, sealAmeJumpAsk(bob, acrDac))      # bob, on his own lane

# alice, on receiving AME kind 0x15:
send(bob, answerAmeJumpAsk(alice, acrDac, ask))

# bob, on receiving AME kind 0x16:
var r = openAmeJump(bob, acrDac, jump)          # r.ok, r.gaveUp
```

`ameSessionBehind` is set before any tag is checked, so a forged frame can
set it. That is harmless: the ask is sealed, and the jump only moves the lane
to where the real sender proves it is. A sender may also send `sealAmeJump`
unasked, for example after its transport reports a long burst.

### Preparing ahead, and what it costs ₊˚⊹♡

**Definitions**

- `send cache` := MKs and key blocks derived before their messages are sent.

A sender may prepare a bounded run of future key blocks off the latency path.
This is **off by default**:

> A full send cache (keys prepared in advance) holds the keys of the next N
> messages. Forward secrecy for messages already **sent** is unchanged. A
> device seized while the send cache is full gives up the next N messages
> that were not sent yet.

Switch it on when latency matters and the device cannot be seized.
`fomkePreparedSecretBytes` reports how many secret bytes a send cache holds.

```nim
setAmeFomkePregeneration(connection, enabled = true, messageCount = 8)
```

### The building blocks

`XHKDF` (XOR Hash Key Derivation Function) is Bifrost's own KDF. It is not
RFC 5869 HKDF. Each round runs every chosen hash ("branch") over the same
length-framed input and XORs the 32-byte answers, so an attacker must break
every chosen branch:

```text
  state(r) --+--> BLAKE3   --+
             +--> SHAKE256 --+--XOR--> state(r+1)
             +--> Gimli    --+
```

The branches are a one-byte bit mask, taken from the layout's switched-on
KDF slots, so both endpoints always pick the same ones:

```text
+-----+-------+-----------+--------------------+--------------------------+
| bit | value | branch    | KDF slot           | compiled when            |
+-----+-------+-----------+--------------------+--------------------------+
|  0  | 0x01  | BLAKE3    | akfaBlake3         | always                   |
|  1  | 0x02  | SHAKE256  | akfaSha3Shake256   | sha3 in bifrostSymmetric |
|  2  | 0x04  | Gimli-XOF | akfaGimliXof       | gimli in bifrostSymmetric|
+-----+-------+-----------+--------------------+--------------------------+
  Argon2id slots ask for no branch. No branch at all -> BLAKE3.
```

The default layout switches on BLAKE3 and GimliXof (mask `0x05`). That mask
derives exactly the bytes the earlier GB3HKDF did, so its "GB3-..." labels
stay. Any other mask is bound into the input, so two masks never share an
output. A build with `-d:bifrostSymmetric=blake3,...` carries no Gimli code at
all. Where several parts use Gimli (XHKDF, AM1P, frame tags), the binary still
holds one Gimli: every part calls the same Tyr module, and Nim compiles a
module once. It supports configurable rounds (default 3),
indexed 32-byte output blocks, several ordered secret inputs, and an optional
bounded memory-mixed mode for password hardening.

The ciphers and MACs come from the session's **layout**, not from FOMKE.
Switching on a second cipher is a layout decision and costs what the benchmark
shows (`fomke_seal_1slot` against `fomke_seal_2slot`).

`TMEAEAD` and `GGAEAD` are no longer separate code. The slot construction
covers both: every switched-on cipher in turn, every switched-on MAC XORed into
one tag. They remain as two named layouts in `ame/level1/presets.nim`:

| preset | ciphers | MACs |
|---|---|---|
| `tmeAeadAmeLayout` | XChaCha20, AES-CTR, Gimli | Gimli, Poly1305 |
| `ggAeadAmeLayout` | Gimli | Gimli |

`presetAmeTier(L)` switches on every slot of the preset layout. The bytes are
**not** the old formats. Nothing sealed by the old code opens under these.

## Dump: messages waiting for a disk 🗑️

Bifrost keeps nothing on a disk. The dump holds what arrived until the keeper says it is written, so nothing is lost in between.

```nim
import protocols/dump
var D = initDumpBuffer()
discard D.offerDump(DumpRecord(stream: "chat/7", sender: "alice", body: msg))
var batch = D.grabDump()
# ... write batch.records to disk ...
discard D.settleDump(batch.ticket)   # or giveBackDump, when the write failed
```

Every byte and every crash case: `docs/dump.md`.

## Archive: data that is stored, not sent 🗄️

**Definitions**

- `space` := one set of records a fixed group can open: a chat of two
  users, one mailbox, one password vault.
- `sealed record` := one value sealed under a key, a label (what it is) and
  a place (where it is stored). 51 bytes + the value.
- `log record` := one entry of a space (a message, a mail), sealed ONCE and
  opened by every member. 29 bytes + tag + the entry.

`src/protocols/archive/` turns keys and bytes into stored bytes and back.
It holds no database and no server; Nebel's boxes decide who keeps what.
Only symmetric keys are stored. The whole design, with every byte, is in
[docs/chat-archive.md](docs/chat-archive.md).

For group records, pass the trusted roster for the expected space to
`openArchiveGroupMember`. The space name doubles as the signed place.
It checks membership at the supplied time and verifies the signature with
those same public keys. See [the example](examples/group_enrollment.nim).
`openArchiveMember` remains the signature-only operation.

Use `openArchiveFile(key, id, sealedManifest, sealedChunks)` for a file
that fits in memory. It returns an answer with the bytes only after every
chunk opens at its expected index, the lengths and total size match and
the BLAKE3 digest matches the manifest. The single-chunk API alone cannot
establish completeness or detect a valid chunk from an earlier version.

```text
password ──Argon2id──▶ login secret ──▶ authKey (server)  ──▶ wrapKey
wrapKey ──opens──▶ master key record ──▶ master key ──▶ sub keys ("vault", ...)
"vault" ──opens──▶ space entry ──▶ space secret ──▶ epoch key ──▶ log record
```

```nim
import bifrost_exchange_protocols

var settings = newArchivePasswordSettings()              # once, at sign-up
var login = deriveArchiveLogin(passwordBytes, "alice", settings)
var master = newArchiveMasterKey()
var stored = sealArchiveMasterKey(login.wrapKey, "alice", 1'u16, master)

# a chat: both members derive the same secret from their FOMKE session
var id = newArchiveSpaceId()
var chat = initArchiveSpace(id, deriveArchiveSpaceSecret(session.fomke, id, 1'u16), 1'u16)
var at = ArchivePosition(gen: 1'u16, lane: newArchiveLane(), epoch: 0, index: 0)
var record = sealArchiveLog(chat, at, messageBytes)    # store this, once
var opened = openArchiveLog(chat, record)              # any member, any device
```

Two rules the caller keeps: the password is Unicode-normalised (NFKC)
before it comes in, and a device saves its next index BEFORE it seals.
`nextArchiveSend` says when to save: it hands out the 19-byte lane state to
keep, once every 16 records, before the first of them is sealed. After a
crash `resumeArchiveSendLane(state)` goes on past every number that may have
been used. `noteArchiveRead` tells a reader what is in order, missing, late
or a duplicate.

## Liveness: closing a link that went quiet ⌜guide⌟

**Definitions**

- `quiet` := no frame from the peer has opened for `ameLivenessQuietMs`.
- `ping` := AME kind `0x09`, sealed by the ratchet; body = probe number
  (u32). `pong` := kind `0x0A`, the same number back.

A phone that leaves the network never says goodbye, so the other end would
hold the link's keys for ever. One end (usually the server) asks, and after
`ameLivenessMisses` unanswered pings it erases the keys:

```text
  time (s)   0          15         30         45         60
             |----------|----------|----------|----------|
             last frame ping 0     ping 1     ping 2     close: clearAmeSession
             heard                                       (every key erased)
```

Any frame that opens counts as an answer, so a busy link is never probed.
A pong is sealed like data: a forged one does not open and counts for
nothing.

```nim
var live = initAmeLiveness(nowMs)        # quiet + misses from [runtime.ame]

# every frame from the peer that opened:
noteAmeHeard(live, nowMs)

# a frame of kind 0x09 / 0x0A came in (alfNone = something else):
var r = handleAmeLivenessFrame(session, live, acrDac, frame, nowMs)
if r.reply.len > 0: send(r.reply)        # we were pinged: the pong

# a timer, about once a second:
var s = stepAmeLiveness(session, live, acrDac, nowMs)
if s.step == alsProbe: send(s.frame)
if s.step == alsClose: dropSocket()      # the keys are already erased
```

Nothing in `ame/level2/liveness.nim` touches a socket. During a half-done
exchange the session may not send; the ping then waits for the next step and
is not counted as unanswered.

## Three relays, side by side ⟡

**Definitions**

- `relay` := a process on a machine in the middle (usually a VPS) that
  carries datagrams between machines that cannot reach each other.
- `neighbour` := one machine a keyed relay has a finished handshake with.
- `link` := the AME session between a relay and one neighbour.

```text
  name                     module (src/protocols/relay/)  the relay ...       keys held
  -----------------------  -----------------------------  ------------------  -------------
  relaySuperFastUDP        super_fast_udp.nim             moves bytes         none
  relayFastExtraFrame      fast_extra_frame.nim           re-seals 16         one link per
                                                          address bytes       neighbour
  relaySlowExtractEncrypt  slow_extract_encrypt.nim       opens, reads,       one link per
                                                          re-seals all        neighbour
```

```text
  question                          SuperFastUDP   FastExtraFrame   SlowExtractEncrypt
  --------------------------------  -------------  ---------------  ------------------
  relay can read the payload?       no             no               YES
  handshakes for phone -> nas       1 (end-end)    2 (link + e2e)   1 per link
  many targets behind one relay?    no (one NAS)   yes, directory   yes, directory
  relay may refuse by content?      no             no               yes (`inspect`)
  extra bytes per frame             0              42 (ART header)  22 + AME frame
  memory per client/neighbour       ~60 B          ~3.5 KB          ~3.5 KB
```

What one neighbour of a keyed relay holds (`RelayNeighbour`,
`relay_node.nim`):

```text
  field      what                                     why it is needed
  ---------  ---------------------------------------  ---------------------
  id         u64 route id                             addressing
  identity   proved name ("phone")                    permission
  address    IP + port its datagrams come from        address -> its keys,
                                                      and where answers go
  carrier    DAC or TCP                               how to seal for it
  router     another relay?                           trust its origin ids?
  session    the link: TK, two lane chain keys,       open + seal
             header and route keys, counters
```

Nothing of it is written to disk: a copy of the link secrets on disk would
outlive the session and break forward secrecy, and the rest is rebuilt by
the next handshake. The link keeps no inbox (`ameNoInbox`), so a
neighbour costs ~3.5 KB instead of ~11.5 KB.

The relay is fed with the address a datagram came FROM; every frame it
returns names the address it must go TO:

```nim
var step = R.feedRelayFastExtraFrame(fromAddress, datagram, nowMs)
for s in step.send:
  sendTo(s.address, s.frame)
```

## relaySuperFastUDP: relaying through a VPS 🌊

**Definitions**

- `VPS` := virtual private server: a small rented machine with a public
  address.
- `NAS` := network-attached storage: here, a home machine with no public
  address.
- `relay` := the process on the VPS that forwards datagrams. It holds no key.
- `relay tag` := the number the relay gives one client; one local socket
  toward the NAS per relay tag.
- `overflow buffer` := datagrams the relay holds while the NAS is silent.

The problem is reachability, not trust. The NAS (home machine) has no public
address; the VPS (rented machine) has one. So the VPS (rented machine) forwards:

```text
clients            VPS                        NAS
(many, anywhere)   (weak CPU, public IP)      (strong, no public IP)
     |                    |                        |
     +---- datagram ----->|                        |
                          +---- same datagram ---->|
                          |<--- answer ------------+
     |<--- answer --------+
```

The relay holds no key, opens no frame, and does not tell a session id from a
sequence number. It moves bytes.

### Why the relay does not authenticate ⌜guide⌟

Authenticating would mean running the handshake, holding keys, and one key
derivation per datagram **on the weakest machine**. It would also let the
relay read everything.

Filtering without secrets is fine there: refusing an address range, refusing
an oversized datagram. Anything that needs a key belongs on the NAS.

### How an answer finds its way back

The relay gives each client a relay tag (one socket toward the NAS per
client). The NAS answers to the socket that sent to it, so the relay tag comes
back with the answer and names the client:

```text
client A --> [ relay tag 1 ] --> NAS      NAS --> [ relay tag 1 ] --> client A
client B --> [ relay tag 2 ] --> NAS      NAS --> [ relay tag 2 ] --> client B
```

A home router works the same way, and **neither endpoint needs to know the
relay exists**. Nothing is added to the datagram: the NAS receives the bytes
the client sent.

A late answer whose relay tag was already released is **discarded**, never
sent to the client that holds that relay tag now. Sending it would give one
client another client's bytes.

### When the NAS goes away

While the NAS is silent, datagrams for it go into the overflow buffer:

```text
NAS answering    -> forward at once, the overflow buffer stays empty
NAS silent       -> hold the most recent few, keep listening
buffer full      -> discard the OLDEST and count it
NAS returns      -> send the held datagrams in order, then carry on
```

The overflow buffer **covers a reboot, not an outage**. Every datagram in it
is one the carrier can recover (DAC repair or a repair request), so holding
more would spend memory on something already recoverable.

The relay follows the NAS to a new address when it reappears. Datagrams held
while it was away are sent to the NEW address, not to the one noted when they
were held.

### The numbers, and why each one is a ceiling

| setting | default | bounds |
|---|---:|---|
| `udpForwardMaxClients` | 512 | relay tags an outsider can make the VPS allocate |
| `udpForwardMaxClientsPerHost` | 64 | relay tags ONE address (any port) may hold; 0 = no limit |
| `udpForwardClientIdleMs` | 120 000 | how long an unused relay tag stays reserved |
| `udpForwardNasKeepaliveMs` | 20 000 | how often a quiet NAS is contacted |
| `udpForwardNasSilentMs` | 60 000 | silence before the NAS counts as away |
| `udpForwardBufferDatagrams` | 64 | datagrams in the overflow buffer |
| `udpForwardBufferBytes` | 262 144 | the same limit in bytes |

Anyone who can send a datagram gets a relay tag, so the table has a top. When
it is full the **newcomer is refused**. Evicting an existing client would let
an outsider push out real clients.

One machine can send from many ports, and each port is a new client to the
relay. So one address holds at most `udpForwardMaxClientsPerHost` relay tags:

```text
limit 2:   203.0.113.7:4000   203.0.113.7:4001    -> both get a relay tag
           203.0.113.7:4002                        -> refused: that address is full
           198.51.100.4:4000                       -> gets a relay tag
```

64 leaves room for many people behind one shared address (a university, a
mobile carrier). A sender who forges MANY addresses is not stopped by this;
the table's top and the VIP list are what remain for that case.

### Who may speak on the sockets toward the NAS

Each relay tag has its own socket toward the NAS, and its port can be guessed.
`fromNas` therefore takes the address a datagram CAME FROM and passes it on
only when that is the NAS:

```text
fromNas(relay, source, tag, bytes, now)
   source is the NAS        -> sent to the client of that relay tag
   source is anyone else    -> dropped, counted in `foreign`; not a sign of life
```

Without the check a stranger could have the relay deliver bytes to a client
while hiding where they came from, and could make a dead NAS look alive.

`noteNasSeen(relay, address, now)` is the ONE call that moves the NAS. Whoever
is named there receives every client's datagrams from then on. Call it for a
frame that authenticated on the control link, or for a reply from the address
the NAS already has. A plain reply from a new address proves nothing.

A nonsensical setting is refused, not corrected: each one bounds memory an
outsider can make the process spend.

### No sockets in the module

`src/protocols/relay/super_fast_udp.nim` only decides. It takes "a datagram
arrived from here at this time" and returns "send these bytes there"; the
caller owns the sockets. Every rule above is testable without a network.

```nim
var
  F: RelaySuperFastUdp = initRelaySuperFastUdp(initTransportAddress("10.0.0.2", 9000'u16))
  step: UdpForwardStep = fromClient(F, client, datagram, nowMs)
## step.send lists what to send, in order. step.send[i].tag names the
## local socket to send from; step.send[i].peer is where it goes.
```

### Slowing everyone down, and several forwarders on one machine ♡

**Definitions**

- `brake level` := 0 (no limit) to 3 (full brakes), the same four steps
  DAC uses.
- `shared port` := one UDP port held by several forwarders at once.

This relay opens no client frame, so it cannot tell a client "slow down". It
has two ways to slow clients, with different jobs:

```text
  1. the SIGNAL   a control link to its ONE server (super_fast_control.nim)
                  forwarder -> server: "level 2" -> server -> every client
  2. the LIMIT    a hard cap on datagrams per second, all clients together
                  (always on guard, even with no server connected)
```

**The signal.** The forwarder has exactly one destination, the server. It also
holds ONE session with that server, for a few control frames. It still holds no
key for client traffic (clients seal end-to-end with the server). It measures
its own load, and sends `dmkBrake [level]` when the level changes and every
10 s while it is above 0:

```text
  client ===== end-to-end session ===== server
     \                                   |
      \_ datagram __ forwarder __________/
                        |  control link: dmkBrake [2]   (tag-0 socket)
                        +==========================> server
  server: slows its own sends to every client, then sends each client dmkBrake [2]
```

```nim
# forwarder side
var ctl = initSuperFastControl(sessionWithServer, capacityPerSecond = 5000)
for o in ctl.tickSuperFastControl(F, nowMs): sendFromTag0(o.peer, o.payload)
discard ctl.fromServerControl(datagramFromTag0)    # the server's stance
# server side
discard server.admitAmeDacPeer(forwarderKey, session, nowMs)
discard server.setAmeDacBrakeSource(forwarderKey)
# client side: the server speaks for the relay
discard client.admitAmeDacPeer(serverKey, session, nowMs, peerIsRelay = true)
```

The level is the larger of the operator's (`setSuperFastBrake`) and the load
level (50 / 75 / 90 % of `capacityPerSecond`). A server or client with
`relayForceRequest = false` is not sent orders it would ignore. A stolen VPS
gives up the control key only: it could then make the server slow its clients,
which it could already do by dropping datagrams.

**The limit.** It caps how many datagrams per second the forwarder passes to
the NAS, **all clients together**. The rest are dropped and counted in
`braked`. Clients feel the drop as loss, and DAC's own repair and path reports
slow them down.

```nim
discard F.setSuperFastBrake(2'u8)   # (ok: true, err: "") when set; level 0 lifts it again
```

| level | datagrams per second (all clients) |
|---|---:|
| 0 | no limit |
| 1 | 4000 |
| 2 | 1000 |
| 3 | 200 |

The numbers are `udpForwardBrakePerSecond`; `initUdpForwardConfig` takes your
own. Answers from the NAS are never braked. This relay also does not read a
client's "I will not follow" message, because it reads no message at all.

**Several forwarders on one machine.** Each forwarder is its own
`RelaySuperFastUdp` and may have its own port. Two may also hold the **same**
port, and the second one gets a warning but is allowed:

```nim
var a = openDacListenerShared(initTransportAddress("0.0.0.0", 9000))   # a.warning == ""
var b = openDacListenerShared(initTransportAddress("0.0.0.0", 9000))   # b.warning != ""
```

```text
  client 1 ─┐                 ┌─ forwarder A
  client 2 ─┼─ UDP port 9000 ─┤        The system gives each client (its
  client 3 ─┘                 └─ forwarder B   address and port) to ONE of them,
                                         always the same one.
```

- It splits **clients**, not targets. Use a shared port only for forwarders
  that lead to the same NAS (more workers on one port). Forwarders for
  different NASes need different ports.
- Every holder must bind with `openDacListenerShared`. A holder made with
  `openDacListener` is let in on Linux but is not part of the split: it may
  get every datagram or none.
- On Windows there is no split: the second bind is allowed, and the system
  decides which socket gets a datagram.
- `udpPortInUse(address)` tells you beforehand whether a port is taken.

### The one socket setting a server must set ⟡

**Definitions**

- `receive queue` := the kernel's buffer of datagrams not yet read by the
  program.

A UDP socket has one receive queue (kernel buffer of unread datagrams). When
it is full, the kernel discards the next datagram without any signal. The
Linux default is 208 KB (`net.core.rmem_default`): enough for one
conversation, too small for a listener with dozens of endpoints.

```nim
# 4 MB of receive queue for this listener. Linux doubles the value for its
# own bookkeeping and caps it at net.core.rmem_max.
var sock = openDacListener(initTransportAddress("0.0.0.0", 9000), 4 * 1024 * 1024)
```

A full receive queue (kernel buffer) discards everything until it drains, so
the losses arrive in RUNS, and a run is the one loss shape FOMKE cannot
absorb. Two places count them:

```text
  /proc/net/snmp   the RcvbufErrors column, whole machine
  /proc/net/udp    the last column, per socket
```

A soak measured it: 2,787 kernel discards in 72 seconds with the default, 2
with 4 MB, and one third more work done.

## relayFastExtraFrame: routing through relays 🐦‍🔥

**Definitions**

- `link` := an ordinary AME session between two neighbours, from an
  ordinary handshake.
- `route frame` := a frame starting with `ART` instead of `AME`. Only its
  16-byte address (target id + origin id) is encrypted, per link; its
  payload is passed on byte for byte.
- `route id` := a u64 naming one node; `0` is reserved.
- `directory` := a router's list of targets (id + name), each shown only to
  the identities written beside it.

The relay above moves bytes and knows nothing. A router knows WHERE a frame
goes, but not WHAT it says. A client makes ONE handshake, with its router.
On that link it can then send two things:

```text
  "AME" frame   for the router itself, FOMKE-sealed  ("whom may I reach?")
  "ART" frame   for someone behind the router        (a route frame)
```

Inside the route frames it runs its own AM1S or AM1P handshake with the
target, end to end, and then the session that handshake opens:

```text
  phone ==link A==> router 1 ==link B==> router 2 ==link C==> nas
          address sealed      opened with A,       opened with B,
          with A              sealed with B        sealed with C
          payload: the phone<->nas handshake / session -- same bytes
                   on every link, readable by phone and nas only
```

```text
  | "ART" 01 | kind | hops | link | counter | target+origin (16) | tag (8) | payload |
                                             \__ one Gimli block _/
```

The 8-byte tag covers the ids and the whole clear header (kind, hops,
counter, payload length). The per-link counter and a 64-frame replay window
stop a replayed frame at the first router it reaches.

```nim
# client side
send(relay, link.sealAmeRouteAsk(acrDac))                # who may I reach?
var dir = link.openAmeRouteDirectory(acrDac, recv(relay))  # [0x20 "nas"]
send(relay, link.sealAmeRouteForward(0x20'u64, e2eFrame))

# relay side
var R = initRelayFastExtraFrame(0x10'u64)
R.addRelayTarget(0x20'u64, "nas", ["phone"])
discard R.admitRelayNeighbour(linkWithPhone, 0x30'u64, "phone", phoneAddr,
  acrDac)
var step = R.feedRelayFastExtraFrame(fromAddress, datagram, nowMs)
for s in step.send: sendTo(s.address, s.frame)
```

Byte layout, replay, who may send to whom, the way answers find their way
back, and what is and is not hidden: [docs/routing.md](docs/routing.md).
Runnable: `nimble exampleRelayFast`.

### VIP places: who is kept when the relay is crowded ♡

**Definitions**

- `congested` := a brake is on, OR the client table is full, OR the NAS is away.
- `VIP` := a client address on a short, fixed list (`vipSlots`, default 8).

```nim
discard F.addSuperFastVip(initTransportAddress("198.51.100.7", 0'u16))   # port 0 = every port
```

Only while the relay is congested, a VIP client is treated differently:

```text
  a brake is on      the cap drops ordinary clients; a VIP is never dropped by it
  the table is full  a VIP newcomer takes the place of the quietest ordinary
                     client (an ordinary newcomer is still refused; a table
                     of VIPs pushes nobody out)
  the NAS is away    VIP datagrams wait in a box of their own (vipBufferDatagrams,
                     default 16) and leave BEFORE the rest
```

**The NAS is always first.** Its answers are never braked, never held back and
never refused a place, so the server can talk to the outside even when many
clients are being dropped.

**What it costs.** While nothing is congested the list is never read: the check
is three compares (`congested`). Measured with 8 VIPs, sender not on the list
(worst case): no measurable difference idle; about 10 to 45 ns per datagram
while congested (`docs/benchmarks.md`).

### Overflow: a small fixed box so a burst is not lost ⟡

**Definitions**

- `overflow ring` := a box with a fixed number of slots, made once. When it is
  full, the OLDEST item leaves to make room.
- `budget` := how many frames one turn may send (0 = no limit).

All three relays have one. Without it, a crowded relay loses everything it
cannot send this instant; with it, a short burst waits and leaves next turn.

```text
  relaySuperFastUDP   udpForwardBufferDatagrams slots   holds datagrams while
                      (initUdpForwardConfig)             the NAS is away
  keyed relays        overflowSlots slots                holds frames past the
                      (initRelayFastExtraFrame(..., overflowSlots = 64))
                                                         budget of a turn
```

```nim
R.setRelayBudget(200)               # at most 200 frames leave per turn
# every turn: the held frames go first, oldest first, up to the budget
var held = R.tickRelayOverflow()
echo R.relayOverflowHeld(), " waiting, ", R.relayOverflowDropped(), " thrown out"
```

The width is set once (default 32, `relayOverflowSlots`; 0 holds nothing) and
never grows, so the memory cost is known in advance. A held frame whose
neighbour has left in the meantime is dropped; it is never sent to whoever now
sits in that slot. Everything held is something DAC can ask for again.
### Slowing neighbours down ⟡

**Definitions**

- `brake level` := 0 (go ham) to 3 (full brakes).
- `stance` := a neighbour's one-time "I will / will not follow your brake".

A crowded relay can tell its neighbours to send slower. Only a relay can
(DAC `dmkBrake`, see `src/protocols/dac/README.md`, "The Brake"):

```nim
var step = R.setRelayBrake(slot, 2'u8, nowMs)       # one neighbour
var steps = R.applyRelayLoad(used, capacity, nowMs) # level from how full: 0..3
var again = R.tickRelayBrakes(nowMs)                # repeat orders; call often
var off = R.resetRelayBrakes(nowMs)                 # everyone back to 00
## send every frame in step.send / steps[i].send to its address
```

A neighbour that is not a relay follows the order unless its
`relayForceRequest` (`configs/default.toml`) is `false`. It then says so once,
when the link starts; the relay keeps that bit (`relayFollowsBrake(R, slot)`)
and stops sending it orders. A neighbour cannot order a relay.

```nim
var C = initAmeDacRelay(defaults, seed)                 # relayForceRequest from the config
discard C.admitAmeDacPeer(key, session, nowMs, peerIsRelay = true)
```

## relaySlowExtractEncrypt: a relay that reads ❧

**Definitions**

- `envelope` := the 22 bytes `RSE`, version, kind, hops, target, origin in
  front of the payload, INSIDE an ordinary FOMKE-sealed AME data frame.
- `inspector` := an optional routine the relay runs on every forward it is
  about to pass on; it sees the payload in clear and may change or refuse it.

Here every link carries ordinary AME data frames, and the routing header
lives inside them. The relay opens the whole frame with the sender's link,
can read and judge the payload, and seals it again with the next link. No
second, end-to-end handshake is needed -- and none would help: the relay
reads everything by design.

```text
  phone ==link A==> relay ==link B==> nas
          AME[A]:          open with A        AME[B]:
          RSE | payload    inspect(payload)   RSE | payload
                           seal with B
```

```text
  offset  size  field
  ------  ----  ----------------------------------------------------
  0       3     magic "RSE"
  3       1     version 0x01
  4       1     kind: 0x01 forward, 0x02 refuse
  5       1     forward: hops left    refuse: reason
  6       8     target id, u64 LE
  14      8     origin id, u64 LE (0 from a client; the first relay
                writes the proved one)
  22      n     payload
```

The AME frame around it already authenticates every byte and keeps its own
replay window, so the envelope has no tag or counter of its own.

```nim
proc noWrites(identity: string, f: var AmeRouteFrame): bool =
  result = identity != "phone" or not textOf(f.payload).startsWith("W:")

var R = initRelaySlowExtractEncrypt(0x10'u64, inspect = noWrites)
# addRelayTarget / admitRelayNeighbour / feed... exactly as above
send(relay, link.sealSlowForward(acrDac, 0x20'u64, bytesOf("R:/notes")))
```

Pick it when the middle machine must DECIDE on the content (narrow rights,
refuse writes, rewrite a field); pick relayFastExtraFrame when it must not
see the content at all. Runnable: `nimble exampleRelaySlow`.

## Layout

**Definitions**

- `protocol folder` := one folder below `src/protocols/`.
- `level folder` := `level0/` to `level3/` inside a protocol folder; the
  number limits what a file may import.

| path | purpose |
|---|---|
| `src/protocols/ame/` | **Who the other endpoint is, and how a frame is sealed.** Algorithms, epochs, handshake, framing, carriers |
| `src/protocols/fomke/` | **One key per message.** XHKDF, the two lanes, the 13-byte envelope |
| `src/protocols/dac/` | **How bytes are cut, paced and repaired.** Chunks, parity, receipts, path lanes |
| `src/protocols/relay/` | The VPS relay: address mapping, NAS keepalive, overflow buffer. Holds no key |
| `src/protocols/chunkyaead/` | Chunked file encryption and tree hashing |
| `src/protocols/transport/` | TCP, UDP, TLS, stream framing, bounded async stream I/O |
| `src/protocols/tls13/` | Pure-Nim TLS 1.3 records, handshake, client and server sessions |
| `src/protocols/bfx2/` | Tagged binary envelopes |
| `evaluation/tests/` | Unit and protocol tests |
| `evaluation/benchmarks/` | Performance measurements |
| `evaluation/statistics/` | Repository and code statistics |

### The level folders ⌜guide⌟

The number of a level folder (`level0/` .. `level3/`) says what a file may
import:

```text
  types.nim   the shapes. Imports almost nothing.
  level0/     may use types.        read a number, write a number
  level1/     may use level0.       one idea each: one message body, one policy
  level2/     may use level1.       one whole job: a session, a package
  level3/     may use level2.       the loop that runs it all
```

A file only reaches *downward*. To learn what something does, start at
`level3/` and read backward; to learn how it is built, start at `level0/` and
read forward.

```text
  src/protocols/dac/level3/link.nim        the DAC loop -- every decision
  src/protocols/ame/level2/seal_open.nim   every seal and open of a frame
```

Each protocol folder has its own `README.md` with one line per file.

## Tasks

| task | command |
|---|---|
| Build library | `nimble buildLib` |
| Run tests | `nimble test` |
| Run examples | `nimble examples` |
| Run the relay examples | `nimble exampleRelayFast`, `nimble exampleRelaySlow` |
| Run benchmarks | `nimble benchmarks` |
| Compare AME with TLS 1.3 (OpenSSL) | `nimble benchVsTls` |
| Soak AME+DAC over real sockets | `nimble soak` |
| Run AVX2 server benchmarks | `nimble benchmarksServerSimd` |
| Test native TLS | `nimble testNativeTls` |
| Test FOMKE | `nimble testFomke` |
| Test CHUNKYAEAD | `nimble testChunkyAead` |
| Test FOMKE AVX2 server profile | `nimble testFomkeServerSimd` |
| Test native TLS against OpenSSL | `nimble testNativeTlsInterop` |
| Check the slim build profiles | `nimble testMinimalAme` |
| Check generated files | `nimble releaseHygiene` |
| Remove generated files | `nimble cleanGenerated` |

`nimble soak` is not part of `nimble test`. It starts separate server and
client PROCESSES on separate loopback addresses with real UDP sockets, loses
datagrams on purpose and replaces endpoints, for as long as it is told:

```sh
nimble soak                                   # two minutes, default shape
nimble soak --seconds=3600 --clients=4        # one hour, four client processes
nimble soak --loss=0 --churn=0 --peers=8      # throughput, nothing induced
```

It ends with `soak: every process finished clean` when no payload arrived
wrong and no error escaped a loop. `docs/soak.md` explains every switch, the
report lines, and what the soak has found.

## Wire Formats: Low-Level View

**Definitions**

- `magic` := the first three letters of a record, followed by one version
  byte.
- `u8/u16/u32/u64` := unsigned integers of 1/2/4/8 bytes, little-endian.
- `offset` := byte position, from 0, inside one layer.

Every magic (three letters + version byte) makes the first four bytes of a
layer read as a name and a number:

```text
DAC   -> chunking, parity, receipts, repair       (dac/level*, no framing)
AME4  -> routing header, then one FOMKE envelope   (ame/level2/wire.nim)
FOMKE -> the message envelope: header, tag, ct     (fomke/level2/wire.nim)
FKU1  -> rotation confirmation                     (fomke/level2/wire.nim)
```

Handshake records travel as ordinary AME frames with a handshake kind, because
there are no traffic keys yet:

```text
AMC2  -> client hello   (kind 0x0C)
AMR2  -> hello retry    (kind 0x0D)  -- the cookie
AMS2  -> server hello   (kind 0x0E)
AMF2  -> client finish  (kind 0x0F)
ASP1  -> secure package, for stored bytes
```

The three letters name the RECORD (C = client hello, S = server hello, R =
retry, F = finish). They are not authentication modes: AMS2 is the server
hello in every mode; AM1S is the pin mode.

### One layer of encryption

After the handshake, the body of an AME frame is one FOMKE envelope. Nothing
wraps it, and nothing is inside it but the application's bytes. A frame is
sealed exactly once.

```text
PHASE A -- the handshake (no traffic keys yet)
  [stream 4] -> AME4 header (kind 0x0C..0x0F) -> AMC2/AMR2/AMS2/AMF2

PHASE B -- after the handshake
  [stream 4] -> AME4 header -> FOMKE envelope -> plaintext
```

### Which mask does which job ⌜guide⌟

A tier (one mask per family) has six masks. Each mask switches slots on for
**one** job and is never used for another:

```text
mask        used for                                    where
----------  ------------------------------------------  -----------------------
KEM         which KEM exchanges run                     exchange_paths
cipher      the keystreams a payload is XORed through   tier_aead (ameTierCrypt)
MAC         THE tag of a frame -- one per frame         tier_aead (ameTierTag)
hash        transcript hash, stack, selection hash --   suites (hashAmeTier)
            never a tag
signature   identity proofs and signed rotations        suites / handshake
KDF         header keys and storage keys                derivation
```

**One tag per frame.** The tag of the cipher and the "MAC on the wire" are
the same tag. It covers the ciphertext AND the AME header (the AAD), so an
edited header fails the tag:

```text
key block (ONE XHKDF call on MK(i)):
[ nonce | cipher key, slot 0 | cipher key, slot 1 | MAC key, slot 0 | MAC key, slot 1 ]
          └────────── cipher mask ──────────────┘   └────────── MAC mask ───────┘

plaintext ─XOR cipher 0─XOR cipher 1─▶ ciphertext
tag = MAC0(input) XOR MAC1(input)     input = layout | tier | AME header | nonce | ciphertext
```

Every cipher slot and every MAC slot has its **own** 32-byte key from its own
position in the key block. No key is used by two algorithms. A second wire MAC
would add bytes to every frame and cover nothing the one tag does not.

Three places use fixed BLAKE3 on purpose, outside the masks: header
protection (both endpoints must always agree, see below), the cookie (only
the responder checks it), and the AM1P proofs and binder (the PSK is the
post-quantum anchor, and BLAKE3 is in every build). MKs always come from
XHKDF, whose branches follow the KDF mask (see "The building blocks").

### TCP stream frame

```text
offset 0        4
       +--------+------------------+
       | Len32  | Payload          |
       | 4 B    | Len bytes        |
       +--------+------------------+
Total = 4 + Len
```

### DAC word: no frame of its own

A DAC word is the body of an AME frame. Its DAC kind is the first byte of that
body:

```text
  +------------- one AME frame -------------+
  | AME header | FOMKE | tag | ciphertext   |
  +------------------------------|----------+
                                 |
                    +------------v-------------+
                    | DAC kind u8 | DAC body   |
                    +--------------------------+
```

The DAC kind is readable only after the tag matched. DAC once had its own
27-byte envelope with an unencrypted, unauthenticated DAC kind, and a frame
from an unknown address could claim a slot in the link table. That envelope is
gone:

| field | why it is gone |
|---|---|
| Magic, Ver | the AME header names the frame and its version |
| Kind | now the first byte of the sealed body, so it is authenticated |
| Flags | never read by the other endpoint |
| Session, Lane, Seq | the AME header carries all three, under the tag |
| Epoch | AME epochs are the only epochs |
| BodyLen | the carrier delimits the frame; the tag covers the length |

### AME frame: fixed **26 B** header

**Definitions**

- `Seq` := the frame counter of one lane, +1 per frame.
- `header key` := per epoch and per direction, the key that masks `Seq`.
- `session id label` := the `sessionId` field in the header. Rotates.
- `session identity` := `auth.sessionId`, mixed into every key. Never rotates.

Magic `"AME"`, version byte **4**.

```text
offset  0     3    4     5      6        14      18     22      26
        +-----+----+-----+------+--------+-------+------+------+---------+
        | AME |Ver | Kind|Cls+Fl| Session|RootLn | Lane | Seq  | Payload |
        | 3B  |u8  | u8  | u8   | u64    |u32    | u32  | u32  | n bytes |
        +-----+----+-----+------+--------+-------+------+------+---------+
Total = 26 + n
```

- **No payload length.** The carrier delimits the frame: TCP by its 4-byte
  prefix, DAC by the datagram. The tag covers the ciphertext length. A frame
  cut in transit fails its tag.
- **No parent lane id.** It always equalled the root lane id.

Byte 5 holds two fields:

```text
bit  7   6   5   4   3   2   1   0
     |   |   |   |   |   +---+---+-- message class (eight values)
     |   |   |   |   +-------------- payload is padded
     +---+---+---+------------------ unused, refused unless 0
```

The header is unencrypted: a receiver must read it to pick its keys. It is
**authenticated**: every byte is AAD (covered by the tag). Clearing the
padded bit does not make a receiver treat filler as data; the frame fails to
open. An unknown flag bit is refused, not ignored.

Kinds: `0x04` ExchangeKeys, `0x05` ExchangeEnvelopes, `0x06` EpochReady,
`0x07` LaneData, `0x0B` DacControl, `0x0C..0x0F` the four handshake records,
`0x10` SessionIdRequest, `0x11` SessionIdAssign, `0x12` ExchangeDeny,
`0x13` HandshakePackage, `0x14` Route directory (see [docs/routing.md](docs/routing.md)),
`0x15` JumpAsk, `0x16` Jump (see FOMKE, Step 8).
Route frames themselves are not AME frames: they start with `ART` (same doc).

ExchangeDeny body (inside the sealed payload):

```text
  offset  size  field
  ------  ----  ---------------------------------------------
  0       4     requestId   the refused request (little-endian)
  4       4     baseEpoch   the epoch it was asked from
  8       2     n           reason length, at most 256
  10      n     reason      UTF-8, e.g. "AME selection keeps 0
                            post-quantum KEM(s) switched on; this side
                            requires 1"
```

#### The masked field: Seq at offset 22 ⌜guide⌟

Authenticated is not private. Seq (the frame counter) grows by one per frame:

```text
watching one link              watching two links
-----------------              -------------------------------------------
how much was sent              "these two flows count up together, so they
when it was idle                are the same conversation"
when it restarted
```

The second column defeats a relay: frames in and frames out would match by
counter. So the four bytes at offset 22 are masked with the header key
(per-epoch, per-direction masking key):

```text
offset 0          22        26        39            55
       +----------+---------+---------+-------------+-------------+
       | AME ...  |   Seq   | FOMKE   |  sample     | ciphertext  |
       |          | masked  | 13 B    |  16 B       |             |
       +----------+----|----+---------+------|------+-------------+
                       |                     |
                       |     BLAKE3-MAC(header key, sample) -> 4 B
                       |                     |
                       +<------- XOR --------+
```

The sample is 16 bytes of the **tag**, which differs on every frame, so the
mask does too. A mask derived from Seq itself would give equal bytes for equal
counters.

Unmasking is the same XOR. The sample lies outside the masked bytes, so a
receiver reads it first.

- **This is not a second encryption layer.** It hides one counter from an
  observer. An edit gains nothing: a flipped bit changes the Seq the receiver
  recovers, that Seq is tag input, and the frame fails to open.
- **The header key is derived once per epoch and direction**, never per frame.
  Deriving it runs every switched-on KDF slot; masking is one keyed BLAKE3
  call over 16 bytes.
- **BLAKE3, not Gimli.** Both endpoints must produce the same mask, and it
  cannot be negotiated. `-d:bifrostSymmetric=` could leave Gimli out of one
  build; BLAKE3 is always compiled.

#### Rotating the session id label ⌜guide⌟

With Seq masked, the session id label (routing value in the header) is the
last field that links frames: eight equal bytes on every frame. It rotates in
two frames:

```text
requester                             answerer
---------                             --------
SessionIdRequest  ------------------>
                                      picks an unused id
                  <------------------ SessionIdAssign (new id inside)
takes the new id                      takes the new id
```

Both frames are sealed under the **old** label, the only one both endpoints
share during the exchange. Each endpoint switches only after the assign frame
is sealed or opened.

| | what it is | rotates? |
|---|---|---|
| `auth.sessionId` | the session identity, mixed into every key | never |
| `sessionId` | the session id label, for routing | yes |

Rotating the label derives nothing again. Every traffic key, both header keys
and every sealed package stay the same. The label is still under the tag.

The receiver accepts the previous label for `ameSessionIdGraceFrames` (100)
more frames, for one carrier only:

```text
TCP   order is guaranteed; every frame after the assign has the new label
DAC   datagrams reorder; a frame sealed before the assign can arrive after it
```

The grace window holds one integer, not a key.

### Padding

Off by default. It is a property of the epoch, so both endpoints hold the same
value or the frame is refused. `setAmePadding(S, apadBlock64)` stages it; it
takes effect at the next rotation, inside the offer, like the tag length. The
responder names it for epoch 1 in its server hello.

When on, the payload is rounded up to whole 64-byte blocks before sealing
(same filler rule as packages, count in the last byte) and the padded bit is
set in the header. It costs **1 to 64 bytes on every frame**. Switch it on
when message sizes would reveal something (which command, who is typing).
`ameFrameOverheadBytes(S)` returns the worst-case bytes per frame, for sizing
datagrams against an MTU (maximum transmission unit).

### FOMKE envelope: header **13 B**

```text
offset  0       4            12     13
        +-------+------------+------+--------+------------+
        | Epoch | Index      | Lane | Tag    | Ciphertext |
        | u32   | u64        | u8   | T bytes| n bytes    |
        +-------+------------+------+--------+------------+
Total = 13 + T + n     (T is 16, 24 or 32; n equals the plaintext length)
```

Four fields are **absent** on purpose:

- **No magic, no version.** The envelope only travels as the body of an AME
  frame, whose kind already names it.
- **No nonce.** Both endpoints derive it from the same step. 24 bytes saved
  per message, and one less field an attacker can set.
- **No ciphertext length.** It is whatever follows the tag.
- **No tag length.** The receiver uses the length its own epoch agreed and
  would refuse any other. A frame of the previous epoch is refused, and the
  carrier sends it again. A package can outlive its epoch; it carries its own
  tag length in its `ASP` (secure package) header.

The tag covers: a label, the layout, the tier, the tag length, the message's
epoch, index and lane, the AAD (the whole AME header), and the ciphertext.

### FKU1 commit (rotation confirmation): fixed **108 B**

Travels inside an authenticated EpochReady frame.

### Size table (default tier, 32-byte tag)

| item | bytes |
|---|---:|
| stream header | 4 |
| AME header | 26 |
| FOMKE header + tag | 13 + 32 = 45 |
| FKU1 | 108 |
| **TCP data overhead** | **4 + 26 + 45 + P = 75 + P** |
| **DAC data overhead** | **27 + 26 + 45 + P = 98 + P** |

With a 16-byte tag the last two are **59 + P** and **82 + P**.

| | AME header | envelope + tag | per frame |
|---|---:|---:|---:|
| two nested AEADs | 36 | 12 + 24 + 32, then 27 + 24 + 32 | **187** |
| one AEAD (encryption + one tag) | 34 | 22 + 32 | **88** |
| no repeated fields | 26 | 13 + 32 | **71** |

### Handshake records

```text
AMC2 client hello  = "AMC" | ver | session u64 | mode u8 | nonce (32)
                           | u16+layout | u16+tier | u16+cookie | ... tail
                             tail, AM1A / AM1S:    u32+offer            (unencrypted)
                             tail, AM1P / AM1P+S:  flag u8 | salt (32) | tag (32)
                                                   | u32+sealed offer   (sealed)
AMR2 hello retry   = "AMR" | ver | session u64 | u16+cookie
AMS2 server hello  = "AMS" | ver | mode u8 | nonce (32) | u32+KEM reply
                           | tagLen u8 | padding u8 | tag | u32+sealed block
AMF2 client finish = "AMF" | ver | tagLen u8 | padding u8 | tag | u32+sealed block
```

- `ver` = 2.
- `mode`: `0` AM1A, `1` AM1S, `2` AM1P, `3` AM1P+S. It alone decides which
  tail follows.
- `flag`: `1` when the sealed hello and the key schedule also took an SK
  (session key), `0` otherwise.

Fixed-size fields carry no length. Variable fields use `u16` where the field
is small by design and `u32` only where a post-quantum key can reach
megabytes.

The two bytes after the KEM reply are epoch 1's tag length and padding
policy. The **responder** chooses; the initiator accepts or stops. They are
unencrypted because the initiator needs them to open the next block, and the
block's tag covers them. With padding on, the sealed blocks are padded too:
hiding who connects while showing the size of their certificate would do half
the job.

A sealed block holds up to two halves, in a fixed order:

```text
server hello block                   AM1A/AM1S   AM1P   AM1P+S
  u32+name | u32 count (1) + tag         -        yes     yes
  certificate body                      yes        -      yes
  u32 count + authority signatures      yes        -      yes
  u32 count + signatures                yes        -      yes

client finish block                  AM1A/AM1S   AM1P   AM1P+S
  u32+name | u32 count (1) + tag         -        yes     yes
  certificate body                      yes        -      yes
  u32 count + authority signatures      yes        -      yes
  u32+transcript hash                   yes       yes     yes
  u32 count + signatures                yes        -      yes
```

All shapes are padded under the same policy, so the block length does not show
the mode.

The certificate body is not length-framed: it is the exact byte string the
authority signed. A length frame would make the verified bytes and the stored
bytes differ.

Offer and reply sizes grow with the KEM public keys and ciphertexts
(FireSaber pk 1312 / ct 1472; X25519 pk 32 / sender pk 32).

### CHUNKYAEAD chunk file (version 2): header **53 B**

One big file is cut into chunks; each chunk is its own file. The manifest (a
list: chunk size, file size, chunk count, the chunk file names) is kept by the
owner. The chunk files may sit on a machine the owner does not trust.

```text
  one chunk file
  ╭────────────────────────────── header, 53 bytes ─────────────────────────────╮
  │ 0..7   magic "CHUNKY01"                                                     │
  │ 8      version            2                                                 │
  │ 9      algorithm          0 xchacha20+gimli | 1 aes+gimli | 2 all three     │
  │ 10..11 tag length         little endian, 1..1024                            │
  │ 12..19 chunk index        little endian, 0 for the first                    │
  │ 20..27 plain length       little endian: bytes of data in this chunk        │
  │ 28..51 nonce              24 bytes, derived from the base nonce + index     │
  │ 52     flags              bit 0 = this is the LAST chunk of the file        │
  ╰─────────────────────────────────────────────────────────────────────────────╯
  ╭──────────────── ciphertext, "plain length" bytes ───────────────╮
  ╰─────────────────────────────────────────────────────────────────╯
  ╭──────────────── tag, "tag length" bytes ────────────────────────╮
  ╰─────────────────────────────────────────────────────────────────╯

  the tag covers:  key + nonce + the 53 header bytes + the ciphertext
```

Three rules keep a cut or edited file from opening:

```text
  what an attacker does                           what stops it
  ──────────────────────────────────────────────  ─────────────────────────────────
  deletes the last chunk(s) and edits the         the new last chunk was sealed
    manifest to match                               with flag 0; the open demands
                                                    flag 1 there ("not marked as the
                                                    last one")
  edits one header byte (index, length, flags,    the header is under the tag
    tag length, algorithm)
  hands in a manifest with "../x" as a chunk      names must be plain file names;
    name, or numbers that overflow                  sizes are bounded before use
```

The reader takes the tag length, the algorithm, the length and the "last"
fact from the MANIFEST it was handed, never from the chunk file. Version 1
files (header 52 B, no flag) are refused with "must be encrypted again":
they could be cut short without notice and cannot be told apart from whole files.

## Issue Playbook

**Downgrade (making two honest ends accept something weaker)**

- **A man in the middle cannot do it to AME.** `nimble testDowngrade` changes every
  byte of each of the four handshake records, with two bit masks, in each trust
  mode (AM1A, AM1S, AM1P, AM1P+S: about 49 900 edits): every edit is refused. None
  gives a weaker accepted handshake, none is silently ignored, none splits the keys.
  The reason is the transcript (every field is signed and keys come from it).
- **A responder answers only its own trust mode.** AM1P+S never falls back to AM1P:
  a hello of another mode is refused (12 of 12 mismatches, tested).
- **A CLIENT may choose a smaller selection than the responder offers.** The
  responder accepts any layout that fits inside the one it lists. The one floor is
  `ameMinPqKems`. The default requires one post-quantum KEM at handshake and
  during later change requests from either side. The `iot` and `iot-min` presets
  set the floor to zero, allowing X25519-only selections when the peer's policy
  permits them. To connect to a default responder, use a layout and tier with a
  post-quantum KEM it offers. Nebel also enforces its own exact layout and tier policy.
- **`acceptAnyCertificate` is encryption against listeners only.** The TLS client can be
  told to skip the chain, name and date checks (opportunistic mail transfer). The server
  must still prove it holds its certificate's key and the Finished messages still bind
  the handshake, so a flipped byte is refused; but someone standing in the middle at the
  very start can present his own certificate. `tls13PeerVerified` says which it was.
- **TLS 1.3 has one profile**: TLS 1.3, ChaCha20-Poly1305, x25519, null compression.
  An older version, another suite or compression is refused, so there is no
  fallback to negotiate (test_tls13_downgrade.nim).
- **STARTTLS can be stripped by someone on the path** (a sender that only asks for
  TLS when offered sends plain mail when the offer disappears). That is how
  opportunistic mail works and not a flaw of the engine; `needTls` on the SMTP
  client refuses to go on without it.

- **Both ends need the same HQC version.** Since 2026-12-24 the HQC slots follow the
  specification of 2026-10-12 (reference v5.1.1). The slot numbers and the sizes of
  the public key and the ciphertext did not change, so a build from before that day
  looks compatible, but its HQC slot arrives at another secret and the handshake or
  rotation fails. Nothing weaker is accepted; it only does not connect. Update both
  ends, or leave the HQC slots out of the tier until both are updated. An HQC secret
  key stored by an older build cannot be read any more (it is 32 bytes now).

**Replay and counters (does a datagram change state before it is proven genuine?)**

Five questions from the 2026 WireGuard, Noise and age advisories, answered for this code:

```text
  question                                          answer                                   shown by
  ------------------------------------------------  ---------------------------------------  -----------------------------
  1 a replayed frame: does it change state?         no. 50 replays leave the whole session   test_replay_state.nim (1):
                                                    EQUAL to a copy taken before them        `receiver == before`
  2 what moves the forwarder's NAS address?        only `noteNasSeen`, called for a pong    relay/super_fast_udp.nim
                                                    on the CONTROL socket from home's own    (fromNas drops every other source);
                                                    address. A datagram on a client's        Nebel forward.nim fromControlSide;
                                                    socket never does. Nebel's forwarder     test_relay_super_fast_udp.nim
                                                    has no follow-home switch (its list of   "not from the NAS goes nowhere"
                                                    targets is the operator's alone: the
                                                    Zephyr class); `--liveness file` takes
                                                    pings out altogether
  3 a frame that fails to open: counters moved?     no. Every single-byte corruption of    test_replay_state.nim (3)
                                                    the next frame (three masks), every cut,
                                                    a tail, and the sender's own frame fed
                                                    back leave the session EQUAL to before
  4 a hello's lists: capped before any key work?    yes: 8 algorithms per family            test_replay_state.nim (4):
                                                    (`ameMaxAlgorithmSlots`) is the size of    all 256 values of every byte
                                                    the array, the decoder refuses a longer   of a layout
                                                    list as a ValueError, and decoding a
                                                    hello is parsing only
  5 an unsigned or wrongly signed handshake?        refused in every mode: every byte of      nimble testDowngrade (about
                                                    all four records changed (bit flips and   74 400 edits), incl. the
                                                    zeroing, so a zeroed count of            signature bytes and counts
                                                    signatures too)
```

**Chunked files**

- **"unsupported chunk version 1"**: the file was sealed by a release before
  2026-11-18. Open it with that release and seal it again; this release will not
  read it, because a version 1 file cannot prove it was not cut short.

**Archive**

- **A user with an umlaut in the password is locked out on a new device**:
  Bifrost does not normalise Unicode (it carries no Unicode tables). The
  client must apply NFKC to the password before `deriveArchiveLogin`; two
  keyboards can type "ä" as different bytes. Not fixed inside Bifrost.
- **"archive Argon2id memory is below the built-in minimum"**: the stored
  settings (or a server) ask for less than 64 MiB / 3 passes. That is
  refused on purpose: it would make passwords cheap to guess offline.
- **Everything rests on the password**: the server holds the sealed master
  key, so whoever copies the server's data may guess offline. Only the
  password's strength and Argon2id stop that (docs/chat-archive.md, 5).

**Handshake and PSK**

- **"client hello did not open under the shared secret"** (AM1P, AM1P+S): the
  two endpoints do not hold the same key for the sealed hello. Check, in
  order: the same PSK name and PSK bytes on both endpoints; the same SK
  (session key) on both endpoints, or none on either. An endpoint restored
  from a backup holds an older SK: remove it on both endpoints with
  `withAmeSessionKey(@[])` and start again with the PSK only.
- **"client used a session key this side does not hold"**: the initiator kept
  an SK from an earlier session and the responder did not. Give the responder
  the same SK, or remove it from the initiator.
- **"client hello did not carry the required session key"**: the responder
  was built with `required = true` and the initiator sent no SK. This setting
  prevents a forced fallback. Set it to `false` only while an endpoint that
  lost its SK gets a new one.
- **"client asked for an authentication mode this side does not run"**: the
  two endpoints are configured with different modes. Nothing is negotiated;
  configure both the same.
- Records from before the key-schedule rework (`ver` 1, mode names AM1C / AM1M)
  are refused with "AME handshake wire version mismatch". Both endpoints must
  run the same build. FOMKE checkpoints written before the tight key (state
  version 5) are refused
  with "FOMKE state version mismatch". There is no conversion; run a new
  handshake.
- **"certificate proof count does not match the pinned root"**: the
  certificate has fewer authority signatures than the authority has slots,
  usually from an older single-algorithm authority. Issue it again.
- **"local clock is too far outside the identity validity window"**: this
  machine's clock is more than one day outside the certificate's window. Fix
  the clock; the library does not guess.
- **"AME handshake step number is wrong"**: a record arrived where another one
  belongs. Records carry their step in the frame sequence; a wrong order is
  refused before parsing.
- `AmeAuthorityRoot` must come from `initAmeAuthorityRoot`. A hand-filled root
  with default values has an empty authority name and is refused.

**Rotation**

- A layout mismatch is refused. Compare the output of `encodeAmeSuiteLayout`.
- A tier mismatch is refused. Compare the output of `encodeAmeMaskTier`.
- A stale offer is refused. Check the request id and the base epoch id.
- A mask with a bit for an unoccupied slot is refused.
- "AME cannot start an exchange while a peer candidate epoch is pending": the
  other endpoint's rotation arrived first. Finish it, then start yours.
- "AME initiator keeps its own exchange during a simultaneous start": both
  endpoints started at once. The responder yields; nothing is lost.
- A tier whose KEM mask equals the current one rotates without a new KEM
  exchange only when `rekeyMask = 0` is passed. The default runs one.
- Data triggers count successfully transferred plaintext bytes, not bytes sent
  again.

**FOMKE**

- **"FOMKE epoch or sender lane mismatch" right after `initAmeSession`**:
  the endpoint role was set *after* `initAmeSession`. The session starts its
  lanes immediately and reads the role from the auth package, so the role must
  be right in `initAmeAuthPackage`.
- **"FOMKE KEM upgrade is pending"** when sealing: a rotation was staged before
  this endpoint finished sending. A responder calls
  `stageAmeSessionFomkeUpgrade` *after* its reply frame is sealed; the carrier
  calls already do this in that order.
- **"FOMKE upgrade confirmation mismatch"**: the two endpoints staged at
  different lane indices. Deliver outstanding messages and empty the reorder
  cache before a rotation.
- **"FOMKE skipped messages must be resolved before a KEM upgrade"**: held
  keys exist. The DAC relay erases them when a package ends; without the relay,
  call `discardAmeSessionSkipped`.
- `fomkeReorderCeiling` outside 4 .. 4096 in a preset or config file refuses
  the whole config (at build time for a preset, at load time for a file). Raise it for links that reorder heavily, not for loss:
  a held key of a lost datagram is erased once it falls further behind than
  the reorder ceiling anyway.

**Routing**

- **A client does not slow down when its relay sends a brake order**: the
  client's `relayForceRequest` is `false`, or the link was admitted without
  `peerIsRelay = true` (then the order is ignored on purpose). The relay sees
  the first case in `relayFollowsBrake`. An order also lapses 30 s after it
  arrived unless the relay repeats it, so a relay that never calls
  `tickRelayBrakes` brakes for 30 s only.
- **A second forwarder on a used port starts with a warning**: expected. See
  "Several forwarders on one machine". A forwarder bound with the plain
  `openDacListener` is not part of the per-client split.
- **A client goes quiet behind its relay, its datagrams counted as
  "relay slot is empty"**: a keyed relay finds a neighbour by the exact
  IP + port its datagrams come from. A home router or a phone network may
  hand the client a NEW port mid-session (NAT rebinding), and from then on
  the relay sees a stranger. The client has to make a new link handshake;
  the relay admits it again under the new address. Not fixed: following an
  address change on the strength of an authenticated frame alone is
  planned, not built.
- **Memory of an endpoint grows while nothing reads `recv`**: every inbox
  mode except `ameNoInbox` (-1) queues each opened packet and grows without
  a ceiling. A relay's own links keep no inbox; an endpoint that does not
  call `recv` should be made with `inboxCapacity = ameNoInbox` and read
  the packet from the open result instead.
- **Every forward comes back as "no route"**: check, in order: the target
  line's `visibleTo` names the identity given to `admitRelayNeighbour` for the
  sender (not its route id); a target behind another router has `via` set to
  that router's route id, and that router is admitted with `router = true`;
  the next router has its own line for the target, visible to THIS router's
  identity. "No route" is deliberately the same answer for "unknown" and
  "not yours".
- **A restriction update gets no acknowledgement**: one neighbour may change
  its part of the book once per second. A second update inside that second
  is dropped (`step.err`: "came too soon"). Send it again after the gap.
  The same silence, with "may not claim", means this neighbour is not one of
  the relay's group claimers (`setRelayGroupClaimers`). A relay in `rmGroup`
  that was never given claimers starts with NONE: it refuses every claim, so
  every frame is refused until the servers are named.
- **relaySuperFastUDP refuses a client although the table is not full**: its
  address already holds `udpForwardMaxClientsPerHost` (64) relay tags. Many
  users behind one shared address can reach that; raise the number, or set
  it to 0, in `initUdpForwardConfig`.
- **relaySuperFastUDP: `foreign` keeps counting**: datagrams arrive on the
  sockets toward the NAS from an address that is not the NAS. Either someone
  is probing those ports (nothing to do: they are dropped), or the NAS
  moved and the relay was not told. The relay learns a move only through
  `noteNasSeen`.
- **A TCP server built on Bifrost crashes with over about 1000 open
  connections**: the TCP calls that take a timeout (`recv`, `connect`) wait
  through Nim's `select`, which has room for 1024 socket numbers (64 on
  Windows). A socket numbered above that is written past the end of its table:
  the process is stopped or its memory is damaged. The UDP receive paths (AME,
  DAC, the relays) wait through Bifrost's own `waitReadable` and are not
  affected; only `connectUdp` (one client connect with a timeout) still uses
  Nim's. Cap a TCP server's open connections well below 1000 until the item in
  `agents/TODO.md` is done.
- **An answer from far away is refused after a while**: the way back exists
  only as a return note, which lives 120 s after the last forward from that
  origin. A target that answers later needs a directory line for the origin
  instead.
- **`feedRelayFastExtraFrame` drops a frame with "AME route block did not
  authenticate"**: the two ends of that link disagree on the route key --
  one side is on an older build, or a frame crossed an epoch switch (it was
  sealed under the old epoch and arrived after the new one). The sender's
  end-to-end layer re-sends; if it keeps happening, make a new link
  handshake.
- **"AME route replay rejected"**: the same route frame arrived twice on
  one link (a duplicate datagram, or someone replaying it), or arrived more
  than 64 frames late. Nothing to fix for a few; many mean the path
  reorders by more than 64 frames.

**FOMKE lanes**

- **"FOMKE message gap exceeds the reorder window"**, and every later frame
  on that lane fails the same way: a burst of losses was wider than the
  reorder window. `ameSessionBehind(S)` is true. Send `sealAmeJumpAsk`; the
  peer answers with `answerAmeJumpAsk`, and `openAmeJump` moves the lane.
  If it keeps happening, size the socket receive queue (see "The one socket
  setting a server must set") before widening `fomkeReorderCeiling`.
- **"FOMKE jump is longer than allowed"**: the lane is further behind than
  `fomkeMaxJump` (default 4096). Raise it in the preset (each position is one
  key step, about 36 us) or start a new session.
- **"FOMKE jump was already used"**: a jump number arrived twice (a
  duplicate datagram or a replay). Nothing to fix.
- **"FOMKE KEM upgrade is pending"** on a jump: a rotation is in flight and
  has fixed both lane positions. Let it finish (or cancel it), then jump.

**Builds and transports**

- **Nim's `send(Socket, string)` is not used for our writes** (std/net,
  Nim 2.2). With its default `SafeDisconn` flag a broken connection is
  swallowed and the call loops forever at full CPU; after a partial write it
  sends again from byte 0. `transport/socket_write.nim` (`writeAllSocket`)
  replaces it for TCP frames, connected UDP and the TLS socket driver.
  Patched around, not fixed upstream: new socket writes must go through
  `writeAllSocket` too. The async path (`writeAsync`) sends with no
  `SafeDisconn` flag, so a vanished peer is reported as a failed write.
- **Nim's `recv(n, timeout)` waits for ALL `n` bytes**, on buffered and
  unbuffered sockets alike, and asyncnet's `recv(n)` does the same on a
  buffered AsyncSocket. A reader wanting "the next chunk" stalls until the
  timeout: the TLS socket driver asked for 4096 bytes and every handshake
  timed out; the async relay forwarded nothing until 8192 bytes piled up.
  `transport/socket_read.nim` (`readAvailableSocket`) and the async
  `readAsyncChunk` hand back what has arrived. Patched around: new
  "read a chunk" code must use them, not `recv(n, timeout)`.
- **`AmeConnectionLost` after a TCP send**: the write failed after the frame
  was sealed, so the connection was closed on purpose (a failed write never
  rewinds the ratchet, see FOMKE "A failed write never reuses a step").
  Reconnect with a new handshake.
- **`ameHasUnsentFrame(S)` stays true** (DAC): the kept frame still fails to
  write. Every `sendAmeDac` tries it first and stops there. Fix the route, or
  `discardAmeUnsentFrame(S)` and accept one lost message.
- AVX2 tasks produce binaries for one CPU family. Use the ordinary tasks for
  x86 machines that may lack AVX2.
- Package repair uses XOR recovery for one lost chunk and exact-chunk requests
  for more; Eir parity checks rebuilt groups.
- Native TLS accepts only TLS 1.3, X25519, Ed25519, SHA-256 and
  `TLS_CHACHA20_POLY1305_SHA256`; anything else is refused.
- Native TLS client trust is a pinned root only. Operating-system trust stores
  and RSA/ECDSA certificate paths are not supported.
- TLS record compression is absent on purpose. Compress HTTP content before
  sealing when the application negotiates a standard content encoding.
- The benchmark task keeps its binary under `--out:build/benchmarks/...`. The
  default `nimble build` command is not a supported artifact path; use
  `nimble buildLib`.
- `nix flake check path:$PWD` validates the package build, the reproducible
  TLS transport tests, and the NixOS module rules.

### Findings the evaluation tools report on purpose ⌜guide⌟

`otter-gate.sh` prints no finding for this repo (2026-12-13), only HINT lines and
submodule pins that were not pushed. Where the code is right and the tool cannot
know it, the source carries a mark with its reason (`otter: kind keep`,
`otter:latest`, `otter: field keep`, `stage: stDone`; Agent-Conventions/OTTER.md).

### Standing risks

- **The primitives are self-made.** XHKDF and the XOR-combined multi-MAC tag
  have no external analysis. The constructions around them are careful
  (domain separation, encrypt-then-MAC, transcript binding, constant-time
  comparison of secrets, all-or-nothing state updates, erased secrets), but
  that cannot rescue a weak primitive. This risk comes first.
- **Metadata is visible by design.** The AME header is authenticated but
  unencrypted: session id label, lane ids and frame length are readable on the
  path (Seq is masked). Identities are not readable; traffic patterns are.
  Padding reduces lengths to 64-byte steps; it does not hide the header or
  the time a frame was sent.
- **A sealed pre-shared hello can be replayed.** A replay gains no key (the
  answer uses a new KEM exchange) but costs the responder one KEM
  encapsulation. The cookie limits this to addresses that can receive.
- **Preparing key blocks ahead weakens forward secrecy for messages not yet
  sent.** Off by default. See the FOMKE section.
- **Routers see addresses, and route payloads look the same on every
  link.** A route frame encrypts target and origin per link, not the
  payload; the payload is the sender's end-to-end session, which routers
  cannot read. Someone watching both sides of a router can still match a
  frame in to a frame out by its payload. A router peer (`router = true`) is
  believed about origins: mark only routers you run.

# Direct LAN Messenger

**Definitions**

- `BMSG` := the length-prefixed frame of the LAN messenger.
- `LAN` := local area network: devices on the same router or switch.

Bifrost includes an Android client and a Nim-WebUI desktop client. Both
exchange the same BMSG (length-prefixed messenger) frames as the automated
transport test.

```text
desktop :48371  <---- local Wi-Fi / Ethernet ---->  Android :48371
```

Run the desktop client:

```sh
nimble runWebui
```

Build it without starting the UI:

```sh
nimble buildWebui
```

Build both Android APKs and run the physical host/phone exchange:

```sh
nimble androidLanTest
```

No router port forwarding is needed when both devices are in the same subnet.
The machine firewall must allow phone-to-host TCP. On NixOS, add these ports
to the system configuration and rebuild:

```nix
networking.firewall.allowedTCPPorts = [ 48371 49371 ];
```

`48371` is the messenger port. `49371` is reserved for the instrumented
device test. The test checks host-to-phone traffic first, then phone-to-host
traffic, and names the firewall when only the return path is blocked.
