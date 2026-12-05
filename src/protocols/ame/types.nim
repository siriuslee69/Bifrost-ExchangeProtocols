## -------------------------------------------------------------------------
## AME Types <- immutable algorithm layouts, mask tiers, and exchange state
## -------------------------------------------------------------------------

import ../types
import ../transport/types as transport_types
import ../dac/types as dac_types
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
    akaX25519 = 0x0F'u8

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
    ahaGimliXof = 0x04'u8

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
    akfaArgon2id = 0x04'u8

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

  AmeMaskTier* {.role: truthState.} = object
    tierId*: uint32
    masks*: AmeTierMasks

  AmeAgreementProposal* {.role: truthState.} = object
    proposalId*: uint32
    layout*: AmeSuiteLayout
    initialTier*: AmeMaskTier

  AmeAgreementDecision* {.role: truthState.} = object
    proposalId*: uint32
    accepted*: bool
    selectionHash*: ByteSeq
    reason*: string

  ## How the two ends prove an in-session exchange request and its reply.
  ##
  ##   aepFrame       nothing extra (DEFAULT). The frame carrying the request
  ##                  is sealed and tagged by the session ratchet; only the
  ##                  two ends hold its keys, so that tag already proves who
  ##                  sent it. The `signatures` field stays empty.
  ##   aepSignatures  one signature per switched-on signature slot (the AM1S
  ##                  way): proof tied to a long-term identity key. Only for
  ##                  sessions that hold signature keys.
  ##
  ## Either way the frame carrying it is sealed by the session's ratchet, so
  ## the public keys and ciphertexts inside are never readable on the wire.
  AmeExchangeProof* = enum
    aepFrame = 0'u8,
    aepSignatures = 1'u8

  AmeExchangeRequest* {.role: truthState.} = object
    targetTier*: AmeMaskTier
    exchangeMask*: uint8
      ## Which KEM slots run an exchange now.
    exchangeIds*: seq[AmeKemAlgorithm]
      ## The same slots as their algorithms -- what travels on the wire
      ## (`encodeAmeExchangeRequest`). Filled by `initAmeExchangeRequest`.
    proof*: AmeExchangeProof
    params*: AmeRuntimeParams
      ## Tunables the initiator wants the next epoch to use. The responder
      ## adopts them, so both sides rotate onto the same values instead of
      ## each following its own observer.

  AmeKeypair* {.role: preparedData.} = object
    ## One KEM or signature key pair, as the primitive gave it.
    ##   publicKey   goes to the other side
    ##   secretKey   stays here; cleared when the pair is no longer needed
    publicKey*: ByteSeq
    secretKey*: ByteSeq

  AmeKemEnvelope* {.role: truthState.} = object
    ciphertext*: ByteSeq
    senderPublicKey*: ByteSeq

  AmeExchangeKeys* {.role: truthState.} = object
    request*: AmeExchangeRequest
    publicKeys*: seq[ByteSeq]
    secretKeys*: seq[ByteSeq]

  AmeExchangeResult* {.role: truthState.} = object
    request*: AmeExchangeRequest
    envelopes*: seq[AmeKemEnvelope]
    sharedSecrets*: seq[ByteSeq]

  AmeExchangeOffer* {.role: truthState.} = object
    requestId*: uint32
    baseEpochId*: uint32
    request*: AmeExchangeRequest
    publicKeys*: seq[ByteSeq]
    signatures*: seq[ByteSeq]

  AmeExchangeReply* {.role: truthState.} = object
    requestId*: uint32
    baseEpochId*: uint32
    request*: AmeExchangeRequest
    envelopes*: seq[AmeKemEnvelope]
    signatures*: seq[ByteSeq]

  ## AmeExchangeState: what each KEM slot has accumulated, not what it last
  ## agreed.
  ##
  ## `stackedSecrets[i]` is NOT the shared secret slot i most recently
  ## produced. It is that secret hashed together with everything the slot
  ## produced before it, so the slot's contribution to the key schedule only
  ## ever gets deeper:
  ##
  ##   first exchange   stack = H( binder, slot, algorithm, 1, secret1 )
  ##   rotation         stack = H( H(stack), binder, slot, algorithm, 2, secret2 )
  ##   rotation         stack = H( H(stack), binder, slot, algorithm, 3, secret3 )
  ##
  ## What that buys: breaking ONE exchange is no longer enough. An attacker
  ## who recovers `secret3` outright -- a broken KEM, a bad random number, a
  ## future machine -- still holds nothing, because the key hangs off the whole
  ## stack and the rest of it is unreachable from `secret3` alone.
  ##
  ## What it costs nothing of: forward secrecy. The old value is erased the
  ## moment the new one is built, and the new one is a one-way image of it, so
  ## a machine seized today still cannot read yesterday.
  ##
  ## `generation[i]` is how deep slot i's stack is -- one per exchange it has
  ## absorbed. It is bound into every key, so two sessions that reached the
  ## same bytes by different routes never share a key.
  AmeExchangeState* {.role: truthState.} = object
    algorithms*: AmeKemAlgorithms
    activeMask*: uint8
    generation*: array[ameMaxAlgorithmSlots, uint32]
    stackedSecrets*: array[ameMaxAlgorithmSlots, ByteSeq]

  AmeProtectedMessage* {.role: truthState.} = object
    payload*: ByteSeq
    authTag*: ByteSeq

  AmeFrameHeader* {.role: truthState.} = object
    magic*: array[3, uint8]
    formatVersion*: uint8
    packetKind*: AmePacketKind
    messageClass*: AmeMessageClass
    flags*: uint8
      ## Shares one wire byte with `messageClass`; see `ameFrameFlagPadded`.
    sessionId*: uint64
    rootLaneId*: uint32
    laneId*: uint32
    sequence*: uint32

  AmeDecodedFrame* {.role: truthState.} = object
    header*: AmeFrameHeader
    payload*: ByteSeq

  AmeIdentitySigningKey* {.role: truthState.} = object
    algorithm*: AmeSignatureAlgorithm
    publicKey*: ByteSeq

  ## The signing side of an authority. One keypair per occupied slot, in the
  ## same order the public stack lists them, so slot `i` of `signingKeys`
  ## always pairs with slot `i` of `secretKeys`.
  AmeAuthorityRoot* {.role: configurator.} = object
    authority*: string
    signingKeys*: seq[AmeIdentitySigningKey]
      ## The authority's public keys, one per slot. A certificate must carry
      ## one valid proof for every slot listed here -- an authority that signs
      ## with two algorithms cannot be forged by breaking only one of them.

  ## How the two sides proved who they are. The names are the ones the key
  ## schedule drawing uses:
  ##
  ##   am1a   AM1A    an Authority vouches (certificate)
  ##   am1s   AM1S    a known Signature key, pinned in advance
  ##   am1p   AM1P    a Pre-shared key; the hello is also encrypted with it
  ##   am1ps  AM1P+S  both of the above at once: the pre-shared key AND a
  ##                  pinned signature key must check out
  AmeAuthenticationMode* = enum
    am1a = 0, am1s = 1, am1p = 2, am1ps = 3
      ## AM1R describes relay topology, so it is not an authentication mode.

  AmePeerTrustResult* {.role: truthState.} = object
    ok*: bool
    mode*: AmeAuthenticationMode
    authority*: string
    algorithms*: seq[AmeSignatureAlgorithm]
    subjectKeyId*: string
    serial*: uint64
    err*: string
    peerKeys*: seq[AmeIdentitySigningKey]
      ## Open door only (handshake_authentication.nim): the public keys the
      ## stranger proved it holds.

# ---- session / connection state (session state) ----

const
  ameSessionProtocolLongName* = "Adaptive Message Encryption"
  defaultAmeInboxCapacity* = 64
    ## Inbox slots a session reserves up front (64 x 96 B = about 8 KB).
    ##
    ##   inboxCapacity   what the session keeps for opened packets
    ##   -------------   ---------------------------------------------
    ##   n > 0           n slots reserved now, more added when needed
    ##   0               nothing reserved, slots added only when needed
    ##   -1              no inbox: a packet lives only in the open result
    ##
    ## Every mode grows when nobody calls `recv`; -1 is the only one that
    ## keeps nothing. A relay neighbour needs no inbox at all.
  ameInboxGrowing* = 0
    ## inboxCapacity: reserve nothing, grow on demand.
  ameNoInbox* = -1
    ## inboxCapacity: keep no inbox; `recv` never returns anything.
  defaultAmeMaxFrameBytes* = 16_777_216
  ameBytesPerMiB* = 1_048_576'u64
  ameSessionProtocolId* = "bifrost.ame.session"
  ameHandshakeNonceLen* = 32
  ameCertificateVersion* = 2'u8

type
  AmeCompressionAlgorithm* = enum
    aczNone = 0x00'u8,
    aczEirRle = 0x01'u8

  AmeCompressionPolicy* {.role: configurator.} = object
    algorithm*: AmeCompressionAlgorithm
    padding*: AmePaddingPolicy
      ## Padding applied after compressing and before encrypting. Switching
      ## compression on forces this on too, whatever it was set to: a
      ## compressed payload whose length still shows is the exact thing that
      ## has been used to read secrets out of other protocols.
    maxPlaintextBytes*: uint32
    maxEncodedBytes*: uint32
    maxExpansionRatio*: uint16

  AmeCarrier* = enum
    acrTcp,
    acrDac

  AmeEndpointRole* = enum
    aerInitiator,
    aerResponder

  AmeTrafficDirection* = enum
    atdInitiatorToResponder,
    atdResponderToInitiator

  AmePathTriggerKind* = enum
    aptManual = 0x00'u8,
    aptTransferredMiB = 0x01'u8,
    aptElapsedMs = 0x02'u8

  AmePathTrigger* {.role: configurator.} = object
    kind*: AmePathTriggerKind
    threshold*: uint64
    enabled*: bool
    fired*: bool

  AmeTierPath* {.role: truthState.} = object
    layout*: AmeSuiteLayout
    tierCount*: uint8
    tiers*: array[ameMaxAlgorithmSlots, AmeMaskTier]
    triggers*: array[ameMaxAlgorithmSlots, AmePathTrigger]
    transferredBytes*: uint64
    elapsedMs*: uint64
    dueMask*: uint8
    currentTierId*: uint32
    inFlightTierId*: uint32

  AmeTierStep* {.role: truthState.} = object
    available*: bool
    targetTier*: AmeMaskTier
    exchangeMask*: uint8
    request*: AmeExchangeRequest

  AmeEpochKeySet* {.role: truthState.} = object
    epochId*: uint32
    layout*: AmeSuiteLayout
    tier*: AmeMaskTier
    exchange*: AmeExchangeState
    transcriptSalt*: ByteSeq
    params*: AmeRuntimeParams
      ## The tunables THIS epoch was created with. They live per epoch, not
      ## per session, because a retiring epoch must keep opening SEALED
      ## PACKAGES that were sealed under its own values while the new epoch
      ## uses the new ones. Bound into every tag, so both endpoints agree.

  AmeAuthPackage* {.role: truthState.} = object
    current*: AmeEpochKeySet
    retiring*: AmeEpochKeySet
      ## The epoch before the last rotation, kept so a sealed package that
      ## was stored under it can still be opened.
      ##
      ## A package is not a frame. It has no ratchet, no sequence, and no
      ## sender waiting to send it again -- it is bytes that came off a
      ## relay, out of a file, or from a courier nobody trusts, and it may
      ## have been sitting there for a week. If the keys are gone the bytes
      ## are gone, and the only sign of it is a plain "authentication
      ## failed".
      ##
      ## So its lifetime is one rotation, and nothing else:
      ##
      ##   rotate ──▶ current becomes retiring, the older retiring is erased
      ##
      ## It used to be erased after a hundred RECEIVED FRAMES instead. That
      ## measured ordinary live traffic and then switched off something live
      ## traffic has nothing to do with, so a busy session destroyed the keys
      ## a stored package needed within a second, while an idle one kept them
      ## for days.
      ##
      ## One rotation is one spare epoch -- the same memory ceiling as the
      ## frame counter had, bounded by the event that actually makes the old
      ## keys obsolete.
      ##
      ## A package that sits through TWO rotations is gone, and that is the
      ## decided policy rather than a gap to close. Keeping more epochs alive
      ## is keeping more key material alive, and the point of rotating is that
      ## old keys stop existing.  reports that case
      ## as , separately from a package whose bytes do not check out,
      ## because the two want opposite responses: discard the first without a
      ## second thought, look into the second.
    sessionId*: uint64
    endpointRole*: AmeEndpointRole
    authenticationMode*: AmeAuthenticationMode
    exchangeBinder*: ByteSeq
      ## What the PROVISIONED secret contributes to every key this session
      ## will ever derive. Derived once from the AM1P shared secret (and the
      ## session key, when one was used) and the
      ## finished transcript, and empty in AM1A and AM1S, which have no
      ## provisioned secret to contribute.
      ##
      ## It is mixed into the accumulated secret of every KEM slot, on the
      ## first exchange and on every rotation after it. So an attacker who
      ## breaks a KEM outright -- and even one who reads the whole state off a
      ## machine -- still cannot follow the session forward without the secret
      ## that was handed over out of band.
      ##
      ## Key-schedule input only. In-session exchange requests are proved with
      ## a key derived from the current epoch (session.nim), not with this. One
      ## secret doing two jobs is how a proof about one of them stops being a
      ## proof about the other.
    localSignatureSecretKeys*: seq[ByteSeq]
    peerSignaturePublicKeys*: seq[ByteSeq]

  AmePendingExchange* {.role: truthState.} = object
    active*: bool
    offer*: AmeExchangeOffer
    secretKeys*: seq[ByteSeq]

  AmePendingIncomingExchange* {.role: truthState.} = object
    active*: bool
    requestId*: uint32
    request*: AmeExchangeRequest
    candidate*: AmeEpochKeySet

  AmeReplayWindow* {.role: truthState.} = object
    initialized*: bool
    highest*: uint32
    bitmap*: uint64

  AmePacket* {.role: truthState.} = object
    payload*: ByteSeq
    carrier*: AmeCarrier
    remoteDac*: dac_types.DacAddress
    remoteTcp*: transport_types.TcpAddress
    sessionId*: uint64
    rootLaneId*: uint32
    laneId*: uint32
    ameSequence*: uint32
    dacSequence*: uint32

  AmeOpenResult* {.role: truthState.} = object
    ok*: bool
    packet*: AmePacket
    err*: string

  ## AmeDacControlOpen: one DAC control datagram, after it authenticated.
  ## kind and body are meaningful ONLY when ok is true -- the kind is read out
  ## of the decrypted plaintext, so a frame that failed its tag never gets far
  ## enough to have one. The same four fields were written out longhand at four
  ## call sites before this had a name.
  AmeDacControlOpen* {.role: preparedData,
      expectedCount: [0, 512], lifeCycle: lcJob.} = tuple
    ok: bool
    kind: DacMessageKind
    body: ByteSeq
    err: string

  AmeSessionInfo* {.role: truthState.} = object
    layoutBytes*: int
    tierId*: uint32
    tierMasks*: AmeTierMasks
    activeKemMask*: uint8
    epochId*: uint32
    sessionId*: uint64
    laneId*: uint32
    pending*: int
    capacity*: int
    transferredBytes*: uint64
    peerTrustRequired*: bool
    peerTrusted*: bool
    peerAuthority*: string

  ## AmeRouteKind: byte 4 of an outer route frame (magic "ART").
  ## See level2/route_wire.nim.
  AmeRouteKind* = enum
    arkUnknown = 0x00'u8,
    arkForward = 0x01'u8,
      ## Carry the payload to `target`. Byte 5 is the hops left.
    arkRefuse = 0x02'u8
      ## A forward went nowhere. Byte 5 is the reason; no payload.

  ## AmeRouteRefusal: why a router did not pass a forward on.
  ##
  ## `arrNoRoute` covers BOTH "no such target" and "you may not see it".
  ## A sender that could tell them apart could find hidden targets by
  ## trying ids one after another.
  AmeRouteRefusal* = enum
    arrNone = 0x00'u8,
    arrNoRoute = 0x01'u8,
    arrHopsSpent = 0x02'u8,
    arrUnreachable = 0x03'u8
      ## The target is known and allowed, but its link is down or could not
      ## take the frame right now. Worth trying again later.

  ## AmeRouteFrame: one outer route frame, opened.
  ## payload: forward only, exactly the bytes the sender handed in --
  ##   usually an end-to-end AME frame no router can open.
  AmeRouteFrame* {.role: preparedData,
      expectedCount: [0, 512], lifeCycle: lcJob.} = object
    ok*: bool
    kind*: AmeRouteKind
    target*: uint64
    origin*: uint64
    hopsLeft*: uint8
    refusal*: AmeRouteRefusal
    payload*: ByteSeq
    err*: string

  ## AmeRouteAskKind: the first byte inside a sealed `ampkRoute` AME frame,
  ## the part where a client talks to the router ITSELF.
  AmeRouteAskKind* = enum
    araUnknown = 0x00'u8,
    araAsk = 0x01'u8,
    araDirectory = 0x02'u8

  ## AmeRouteEntry: one line of a router's directory.
  AmeRouteEntry* {.role: preparedData.} = object
    id*: uint64
    name*: string

  ## AmeRouteDirectory: one directory question or answer, opened.
  ##   ask        start
  ##   directory  start, total, entries
  AmeRouteDirectory* {.role: preparedData,
      expectedCount: [0, 512], lifeCycle: lcJob.} = object
    ok*: bool
    kind*: AmeRouteAskKind
    start*: uint16
    total*: uint16
    entries*: seq[AmeRouteEntry]
    err*: string

template assignAmeKeypair*(call: untyped) {.role: helper.} =
  ## call: a Tyr keypair call whose public/secret pair fills `result`.
  ## The one template for every KEM and every signature slot: their key-pair
  ## objects both hold `publicKey` and `secretKey`.
  var k = call
  result.publicKey = k.publicKey
  result.secretKey = k.secretKey
