## -------------------------------------------------------------------------
## AME Types: the protected frame on the wire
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

type
  AmeProtectedMessage* {.role: preparedData.} = object
    payload*: ByteSeq
    authTag*: ByteSeq

  AmeFrameHeader* {.role: preparedData.} = object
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

  # otter: kind keep two protocols, two headers; only the word payload is shared
  AmeDecodedFrame* {.role: preparedData.} = object
    header*: AmeFrameHeader
    payload*: ByteSeq

