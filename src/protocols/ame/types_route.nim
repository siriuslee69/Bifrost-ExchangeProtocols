## -------------------------------------------------------------------------
## AME Types: route directory records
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
import ./types_session

type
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

