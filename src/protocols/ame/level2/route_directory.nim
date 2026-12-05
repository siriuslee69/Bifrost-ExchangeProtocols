## -------------------------------------------------------------------------
## AME Route Directory <- asking the router itself "whom may I reach?"
## -------------------------------------------------------------------------
##
## This is the one routing question a client puts to the router ITSELF, so
## it travels as an ordinary AME frame, sealed by the link's FOMKE ratchet
## like any message to the router. Routed traffic does not come through
## here; it uses outer "ART" frames (route_wire.nim).
##
##   phone -- AME kind 0x14 [ask, start 0] ---------------> router
##   phone <-- AME kind 0x14 [directory: 0x20 "nas", ...] -- router
##
## ╭─ ❧ Def. 1: the two bodies, inside the sealed plaintext 🌊
##
##   ask        01 | start u16
##   directory  02 | start u16 | total u16 | count u8 | count x entry
##                   entry = id u64 | name length u8 | name (<= 32 bytes)
##
## Every number is little-endian.
##
## Example 1. The router knows two targets the phone may see:
##
##   phone  -> router   01 00 00
##   router -> phone    02 00 00 02 00 02
##                      20 00 00 00 00 00 00 00 03 6e 61 73      0x20 "nas"
##                      21 00 00 00 00 00 00 00 03 63 61 6d      0x21 "cam"
##
## ╭─ ❧ Def. 2: pages 🐦‍🔥
##
## One frame holds at most 24 entries, so a directory fits one datagram:
## 24 x (8 + 1 + 32) + 6 = 990 bytes of body. A longer list is read page by
## page:
##
##   ask start=0   -> start 0,  total 50, 24 entries
##   ask start=24  -> start 24, total 50, 24 entries
##   ask start=48  -> start 48, total 50, 2 entries     <- done

import ../../types
import ../types
import ../level0/bytes
import ./seal_open
import ../../byte_codec
import runePragmas

const
  ameRouteNameMax* = 32
    ## Longest name a directory entry may carry, in bytes.
  ameRoutePageEntries* = 24
    ## Most directory entries in one frame (Def. 2).

proc requireRouteName*(name: string) {.role: parser.} =
  ## name: one directory name, refused when it cannot be written.
  if name.len > ameRouteNameMax:
    raise newException(ValueError, "AME route name is longer than 32 bytes")

proc encodeRouteDirectory(D: AmeRouteDirectory): ByteSeq {.
    role: dataWriter.} =
  ## D: one question or one page of answer, as plaintext (Def. 1).
  result = @[uint8(ord(D.kind))]
  appendU16Le(result, D.start)
  if D.kind == araAsk:
    return
  if D.kind != araDirectory:
    raise newException(ValueError, "AME route directory kind is unknown")
  if D.entries.len > ameRoutePageEntries:
    raise newException(ValueError, "AME route directory page is too long")
  if int(D.start) + D.entries.len > int(D.total):
    raise newException(ValueError, "AME route directory page passes its total")
  appendU16Le(result, D.total)
  result.add(uint8(D.entries.len))
  for e in D.entries:
    requireRouteName(e.name)
    appendU64Le(result, e.id)
    result.add(uint8(e.name.len))
    appendAmeLabel(result, e.name)

proc sealAmeRouteDirectory*(S: var AmeSession, carrier: AmeCarrier,
    D: AmeRouteDirectory): ByteSeq {.role: orchestrator,
    tag: "ame|wire".} =
  ## S/carrier: the link and its transport. D: a question or a page.
  result = sealControlFrame(S, ampkRoute, carrier, encodeRouteDirectory(D))

proc sealAmeRouteAsk*(S: var AmeSession, carrier: AmeCarrier,
    start: uint16 = 0'u16): ByteSeq {.role: orchestrator, tag: "appApi".} =
  ## S/carrier: session with the router. start: first entry wanted (Def. 2).
  result = sealAmeRouteDirectory(S, carrier,
    AmeRouteDirectory(kind: araAsk, start: start))

proc decodeRouteEntries(A: openArray[uint8],
    D: var AmeRouteDirectory) {.role: parser.} =
  ## A: whole plaintext, kind byte first. D: filled with the page.
  var
    r: WireReader = wireReader("AME route directory", 3)
    count: int = 0
    nameLen: int = 0
    e: AmeRouteEntry = default(AmeRouteEntry)
  D.total = r.takeU16(A)
  count = int(r.takeU8(A))
  if count > ameRoutePageEntries or int(D.start) + count > int(D.total):
    raise newException(ValueError, "AME route directory page is invalid")
  while D.entries.len < count:
    e.id = r.takeU64(A)
    nameLen = int(r.takeU8(A))
    if nameLen > ameRouteNameMax:
      raise newException(ValueError, "AME route name is longer than 32 bytes")
    e.name = bytesToString(r.takeFixed(A, nameLen))
    D.entries.add(e)
  if not r.atEnd(A):
    raise newException(ValueError, "AME route directory has trailing bytes")

proc decodeRouteDirectory(A: openArray[uint8]): AmeRouteDirectory {.
    role: parser, tag: "ame|parsing|wire".} =
  ## A: opened plaintext of one kind-0x14 frame.
  wireReader("AME route directory message").need(A, 3)
  result.start = readU16Le(A, 1)
  case A[0]
  of uint8(ord(araAsk)):
    result.kind = araAsk
    if A.len != 3:
      raise newException(ValueError, "AME route ask has the wrong length")
  of uint8(ord(araDirectory)):
    result.kind = araDirectory
    decodeRouteEntries(A, result)
  else:
    raise newException(ValueError, "AME route directory kind is unknown")
  result.ok = true

proc openAmeRouteDirectory*(S: var AmeSession, carrier: AmeCarrier,
    frame: openArray[uint8]): AmeRouteDirectory {.role: orchestrator,
    tag: "appApi".} =
  ## S/carrier: the link and its transport. frame: one AME frame of kind
  ## 0x14. Nothing here raises: `ok` false and `err` say what was wrong.
  var
    opened: tuple[ok: bool, payload: ByteSeq, err: string] = (ok: false,
      payload: @[], err: "")
  try:
    opened = openControlFrame(S, frame, ampkRoute, carrier)
    if not opened.ok:
      return AmeRouteDirectory(err: opened.err)
    result = decodeRouteDirectory(opened.payload)
  except CatchableError as exc:
    result = AmeRouteDirectory(err: exc.msg)
