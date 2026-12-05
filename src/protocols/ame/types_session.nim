## -------------------------------------------------------------------------
## AME Types: session state: epochs, keys in use, packets, replay
## -------------------------------------------------------------------------
##
## One subject of ame/types.nim (which imports and exports every part).

import ../types
import ../transport/types as transport_types
import ../dac/types as dac_types
import protocols/containers/answer
import runePragmas
import ./types_suite
import ./types_exchange
import ./types_frame
import ./types_identity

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

  AmeTierStep* {.role: preparedData.} = object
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

  AmePacket* {.role: preparedData.} = object
    payload*: ByteSeq
    carrier*: AmeCarrier
    remote*: TransportAddress  ## who sent it (either carrier)
    sessionId*: uint64
    rootLaneId*: uint32
    laneId*: uint32
    ameSequence*: uint32
    dacSequence*: uint32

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

  AmeSessionInfo* {.role: preparedData.} = object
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
