## -------------------------------------------------------------------------
## AME Types: the words both sides agree on: frame kinds, algorithms, layouts, tiers
## -------------------------------------------------------------------------
##
## One subject of ame/types.nim (which imports and exports every part).

import ../types
import ../transport/types as transport_types
import ../dac/types as dac_types
import protocols/containers/answer
import runePragmas

const
  ameMagic* = [uint8('A'), uint8('M'), uint8('E')]
    ## Three letters, not four. The version is the byte that follows, so the
    ## first four bytes of every AME frame read as "AME" plus one number.
  ameFormatVersion* = 4'u8
  ameFrameHeaderLen* = 26
  ameMaxAlgorithmSlots* = 8
  ameProtectionKeyLen* = 32
  ameProtectionAuthTagLen* = 32
    ## The tag length AME uses when nothing selects another. Kept as a
    ## constant because several sizing helpers still name it directly; the
    ## per-session value lives in `AmeRuntimeParams.authTagLen`.

  ## Byte 5 of every frame header holds two things at once. The low three
  ## bits name the message class, which has eight values and needs no more
  ## room than that. The five bits above it are flags about the frame itself.
  ##
  ##   bit  7   6   5   4   3   2   1   0
  ##        |   |   |   |   |   +---+---+-- message class (0..7)
  ##        |   |   |   |   +-------------- payload is padded
  ##        +---+---+---+------------------ unused, must be zero
  ##
  ## Unused bits are refused rather than ignored, so a flag added later can
  ## never be silently dropped by an older peer that would not honour it.
  ameFrameClassMask* = 0x07'u8
  ameFrameFlagPadded* = 0x08'u8
    ## The frame body was padded to whole blocks before it was sealed. The
    ## receiver strips the padding after the tag checked out, never before.
  ameFrameKnownFlags* = ameFrameFlagPadded

type
  AmePacketKind* = enum
    ampkUnknown = 0x00'u8,
    ampkAgreementProposal = 0x01'u8,
    ampkAgreementAccept = 0x02'u8,
    ampkAgreementReject = 0x03'u8,
    ampkExchangeKeys = 0x04'u8,
    ampkExchangeEnvelopes = 0x05'u8,
    ampkEpochReady = 0x06'u8,
    ampkLaneData = 0x07'u8,
    ampkProblem = 0x08'u8,
    ampkPing = 0x09'u8,
    ampkPong = 0x0A'u8,
    ampkDacControl = 0x0B'u8,
    ampkClientHello = 0x0C'u8,
    ampkHelloRetry = 0x0D'u8,
    ampkServerHello = 0x0E'u8,
    ampkClientFinish = 0x0F'u8,
    ampkSessionIdRequest = 0x10'u8,
    ampkSessionIdAssign = 0x11'u8,
    ampkExchangeDeny = 0x12'u8,
      ## The answer to an exchange request this side refuses (its minimum,
      ## or a selection that cannot be run). The requester stays on its
      ## current algorithms and may send again.
    ampkHandshakePackage = 0x13'u8
      ## A DAC package shard carrying a pre-session handshake record.
    ampkRoute = 0x14'u8
      ## A client asking the router ITSELF which targets it may reach, and
      ## the answer. Sealed by the session ratchet like every control frame.
      ## Routed traffic does NOT use this kind: it travels in outer "ART"
      ## frames (level2/route_wire.nim).
    ampkJumpAsk = 0x15'u8
      ## "I cannot follow your lane any more." Sent by the receiver of a
      ## stuck lane, sealed on its OWN lane, which still works.
    ampkJump = 0x16'u8,
      ## The answer: "my next message is number N", proved with a jump key
      ## instead of the ratchet -- the ratchet is the part that is stuck.
      ## See level2/lane_jump.nim.
    ampkRestriction = 0x17'u8
      ## A neighbour's own restriction for the relay: its accept and reject
      ## lists, a profile index, or the members its server claims. Sealed on
      ## the link like every control frame; Bifrost applies it, no app sees it.
      ## See relay/restriction.nim.
    ampkHandshakeProbe = 0x18'u8
      ## Small, stateless UDP request for an address cookie.
    ampkHandshakeCookieShard = 0x19'u8
      ## A client handshake package shard with its address cookie attached.

  AmeMessageClass* = enum
    amcStatus = 0x00'u8,
    amcTelemetry = 0x01'u8,
    amcControl = 0x02'u8,
    amcProfile = 0x03'u8,
    amcUserdata = 0x04'u8,
    amcSecret = 0x05'u8,
    amcArchive = 0x06'u8,
    amcRecovery = 0x07'u8

  ## How many bytes of authentication tag every protected message carries.
  ## The three values are the only ones expressible, so an out-of-range
  ## length cannot be built, stored or decoded into existence.
  ##
  ##   aatl32   256-bit authentication. The default, and what to keep on a
  ##            link that can afford it.
  ##   aatl24   192-bit. Eight bytes back per message.
  ##   aatl16   128-bit. The conventional floor, and worth it when the
  ##            payload is a handful of bytes and the tag dominates.
  ##
  ## This is a SESSION parameter, never a wire-supplied one. The receiver
  ## checks the arriving tag against the length its own session agreed; if it
  ## trusted the length field in the message instead, a sender could truncate
  ## the tag to one byte and forge with probability 1/256.
  AmeAuthTagLen* = enum
    aatl16 = 16'u8,
    aatl24 = 24'u8,
    aatl32 = 32'u8

  ## Whether a payload is rounded up to whole blocks before it is encrypted,
  ## so its exact length stops being visible on the wire. The wire value IS
  ## the block size, which is why `apadNone` is zero.
  ##
  ##   apadNone     no padding. The ciphertext is exactly as long as the
  ##                plaintext, and every observer learns that length.
  ##   apadBlock64  round up to a multiple of 64 bytes. Costs 1 to 64 bytes
  ##                per message and is REQUIRED whenever the payload was
  ##                compressed first -- see level1/padding.nim for why.
  AmePaddingPolicy* = enum
    apadNone = 0'u8,
    apadBlock64 = 64'u8

  ## Knobs AME exposes for something above it to tune per connection. They
  ## are part of the epoch, so both endpoints hold the same values and a
  ## change takes effect at the next tier rotation rather than mid-flight.
  AmeRuntimeParams* {.role: configurator.} = object
    authTagLen*: AmeAuthTagLen
    padding*: AmePaddingPolicy

  AmeKemAlgorithm* = enum
    akaFireSaber = 0x01'u8,
    akaNtruHps4096821 = 0x02'u8,
    akaMlKem1024 = 0x03'u8,
    akaFrodo1344Aes = 0x04'u8,
    akaHqc5 = 0x05'u8,
    akaSaber = 0x06'u8,
    akaNtruHps2048677 = 0x07'u8,
    akaMlKem768 = 0x08'u8,
    akaFrodo976Aes = 0x09'u8,
    akaHqc3 = 0x0A'u8,
    akaLightSaber = 0x0B'u8,
    akaNtruHps2048509 = 0x0C'u8,
    akaFrodo640Aes = 0x0D'u8,
    akaHqc1 = 0x0E'u8,
    akaX25519 = 0x0F'u8,
    ## Larger lattice sets (2026-12-24): 0x10 is official NIST Round-3;
    ## 0x11..0x18 are Tyr's own 2x and 4x sets; 0x19..0x1C are Tyr's nbar=16
    ## 512-bit-secret FrodoKEM sets (see Tyr docs/research/larger_kems.md).
    akaNtruHps40961229 = 0x10'u8,
    akaMlKem2048 = 0x11'u8,
    akaMlKem4096 = 0x12'u8,
    akaSaber8 = 0x13'u8,
    akaSaber16 = 0x14'u8,
    akaFrodo2688Aes = 0x15'u8,
    akaFrodo5376Aes = 0x16'u8,
    akaFrodo2688Shake = 0x17'u8,
    akaFrodo5376Shake = 0x18'u8,
    akaFrodo2688S512Aes = 0x19'u8,
    akaFrodo5376S512Aes = 0x1A'u8,
    akaFrodo2688S512Shake = 0x1B'u8,
    akaFrodo5376S512Shake = 0x1C'u8

  AmeCipherAlgorithm* = enum
    acaXChaCha20 = 0x01'u8,
    acaGimli = 0x02'u8,
    acaAesCtr = 0x03'u8,
    acaChaCha20 = 0x04'u8

  AmeMacAlgorithm* = enum
    amaBlake3 = 0x01'u8,
    amaGimli = 0x02'u8,
    amaPoly1305 = 0x03'u8,
    amaSha3 = 0x04'u8

  AmeHashAlgorithm* = enum
    ahaBlake3 = 0x01'u8,
    ahaSha3 = 0x02'u8,
    ahaShake256 = 0x03'u8,
    ahaGimliXof = 0x04'u8,
    ahaKeccakXof512 = 0x05'u8
      ## Tyr's Keccak-f[1600] XOF with c = 1024 bits (r = 72 B, 0x1f domain).

  ## Ed448 used to sit at 0x02. It existed only as a liboqs algorithm, so
  ## keeping it would have forced every AME build to link liboqs. The slots
  ## below are renumbered contiguously rather than leaving a hole, because
  ## the layout decoder range-checks ids and a hole would let an undefined
  ## value through.
  AmeSignatureAlgorithm* = enum
    asaEd25519 = 0x01'u8,
    asaDilithium44 = 0x02'u8,
    asaDilithium65 = 0x03'u8,
    asaDilithium87 = 0x04'u8,
    asaFalcon512 = 0x05'u8,
    asaFalcon1024 = 0x06'u8,
    asaSphincsShake128f = 0x07'u8,
    asaEd25519Falcon512Hybrid = 0x08'u8,
    asaEd25519Falcon1024Hybrid = 0x09'u8

  AmeKdfAlgorithm* = enum
    akfaBlake3 = 0x01'u8,
    akfaSha3Shake256 = 0x02'u8,
    akfaGimliXof = 0x03'u8,
    akfaArgon2id = 0x04'u8,
    akfaKeccakXof512 = 0x05'u8
      ## Tyr's Keccak-f[1600] XOF with c = 1024 bits (r = 72 B, 0x1f domain).

  AmeAlgorithmEnum* = AmeKemAlgorithm | AmeCipherAlgorithm | AmeMacAlgorithm |
    AmeHashAlgorithm | AmeSignatureAlgorithm | AmeKdfAlgorithm
    ## The six algorithm families of a suite.

  AmeAlgorithmList*[E: AmeAlgorithmEnum] {.role: configurator.} = object
    ## The slots of ONE family, in wire-id order: 1 to 8 of them.
    ##   length      how many slots are used
    ##   algorithms  the slots; entries past `length` are unused
    length*: uint8
    algorithms*: array[ameMaxAlgorithmSlots, E]

  AmeKemAlgorithms* = AmeAlgorithmList[AmeKemAlgorithm]
  AmeCipherAlgorithms* = AmeAlgorithmList[AmeCipherAlgorithm]
  AmeMacAlgorithms* = AmeAlgorithmList[AmeMacAlgorithm]
  AmeHashAlgorithms* = AmeAlgorithmList[AmeHashAlgorithm]
  AmeSignatureAlgorithms* = AmeAlgorithmList[AmeSignatureAlgorithm]
  AmeKdfAlgorithms* = AmeAlgorithmList[AmeKdfAlgorithm]
    ## Names for the six lists, so a layout reads as what it holds.

  AmeSuiteLayout* {.role: configurator.} = object
    kems*: AmeKemAlgorithms
    ciphers*: AmeCipherAlgorithms
    macs*: AmeMacAlgorithms
    hashes*: AmeHashAlgorithms
    signatures*: AmeSignatureAlgorithms
    kdfs*: AmeKdfAlgorithms

  AmeFamily* = enum
    ## The six algorithm families of a suite, in wire order.
    afKem, afCipher, afMac, afHash, afSignature, afKdf

  AmeTierMasks* = array[AmeFamily, uint8]
    ## One mask per family; bit i set means slot i is switched on (MSB first).
    ##   masks[afKem] = 0b1100_0000  ->  KEM slots 0 and 1 are on

  AmeMaskTier* {.role: configurator.} = object
    tierId*: uint32
    masks*: AmeTierMasks

