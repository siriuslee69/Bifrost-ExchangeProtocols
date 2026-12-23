## -------------------------------------------------------------------------
## Restriction <- the frame, the one check every forward goes through, and
##                the book's persistent form
## -------------------------------------------------------------------------
##
## A relay decides, for each frame it would pass from one neighbour to
## another, whether it may. The relay operator picks ONE mode per relay; each
## device sets its own part by an AME control frame, kind 0x17, sealed on its
## link. Bifrost reads that frame itself. The modes are described in
## restriction_types.nim; which of them are compiled in is decided there too.
##
##   mode        decides by                          set by        cost
##   ----------  ----------------------------------  ------------  -------------
##   rmOpen      nothing: every pair may talk        operator      none
##   rmGroup     one group object: members, endpoints device        a link each
##               and the links between them
##   rmListed    the target's accept and reject      target device a list each
##               lists of source ADDRESSES
##   rmAllowed   the target's allowed list: who      target device a list each
##               may reach it (empty = nobody)
##
## THE CHECK RUNS AT EVERY HOP. Each relay tests the frame against the
## neighbour it is about to pass it to, so a restricted pair is stopped at the
## first relay that knows it, not at the end.
##
## The control frame body, every integer little-endian:
##
##   offset  field
##   ------  ---------------------------------------------------------------
##   0       version: 1 = update, 2 = acknowledgement
##   1       op (update only): 1 listed, 2 allowed, 3 group
##   2...    the op's payload
##
##   listed:  u8 accept count | addresses | u8 reject count | addresses
##   allowed: u8 count | addresses
##   group:   u8 count | (u16 length | identity) each
##
##   address = u8 family | bytes | u16 port
##     family 0: any host, no bytes      (text "*")
##     family 4: 4 bytes, the dotted quad
##     family 6: 16 bytes, network order
##     port 0 matches any port
##
## A body cut short, with an unknown version or op, or a count above the
## limit, is refused with a reason. Nothing here raises for a neighbour.

import ../types
import runePragmas
import ../ame/types
import ../ame/level2/seal_open
import ../ame/level2/wire
import ./restriction_types
import protocols/intake/address
import ./restriction_address
import ./restriction_group
import ./restriction_listed
import ./restriction_allowed
import ./restriction_filter

export restriction_types, address, restriction_address, restriction_group,
  restriction_listed, restriction_allowed, restriction_filter

## ------------------------------ the check ------------------------------

proc restrictionAllows*(B: RestrictionBook, mode: RestrictionMode,
    src, dst: string, srcAddress: SourceAddr): bool {.role: parser.} =
  ## B/mode: the book and the one mode in force.
  ## src/dst: the identities of the two neighbours; srcAddress: where the frame
  ## arrived from, already compact. The one check every forward goes through.
  ## A mode that is not compiled in refuses: a relay never passes what it
  ## cannot check.
  var
    i: int = findReach(B, dst)
    none: SourceRules = SourceRules()
  case mode
  of rmOpen:
    result = true
  of rmGroup:
    when restrictionGroupBuilt:
      result = groupAllows(B.group, src, dst)
    else:
      result = false
  of rmListed, rmAllowed:
    if i < 0:
      result = filterAllows(mode, none, srcAddress)
    else:
      result = filterAllows(mode, B.reach[i].rules, srcAddress)

proc checkRestrictionMode*(mode: RestrictionMode): Outcome {.
    role: parser.} =
  ## mode: a mode a relay is about to switch on. ok when it is compiled in,
  ## else err says why not.
  if restrictionBuilt(mode):
    return succeeded()
  result = failed("restriction mode " & $mode & " is not compiled into this relay")

proc applyRestrictionUpdate*(B: var RestrictionBook, identity: string,
    U: RestrictionUpdate): Outcome {.role: actor.} =
  ## B/identity/U: the book, the neighbour that sent U, and the decoded update.
  ## ok when applied, else err says why not.
  if U.ack:
    return failed("an acknowledgement is not an update")
  case U.op
  of restrictionOpListed:
    when restrictionListedBuilt:
      result = setListed(B, identity, U.rules.accept, U.rules.reject)
    else:
      result = checkRestrictionMode(rmListed)
  of restrictionOpAllowed:
    when restrictionAllowedBuilt:
      result = setAllowed(B, identity, U.rules.allowed)
    else:
      result = checkRestrictionMode(rmAllowed)
  of restrictionOpGroup:
    when restrictionGroupBuilt:
      result = setGroup(B, identity, U.members)
    else:
      result = checkRestrictionMode(rmGroup)
  else:
    result = failed("restriction op " & $U.op & " is not one of 1, 2, 3")

## ------------------------------ the bytes ------------------------------

proc putU16(B: var ByteSeq, v: int) {.role: helper.} =
  ## B/v: append v as two little-endian bytes.
  B.add uint8(v and 0xFF)
  B.add uint8((v shr 8) and 0xFF)

proc putText(B: var ByteSeq, s: string): Outcome {.role: helper.} =
  ## B/s: a u16 length, then the bytes.
  if s.len > restrictionMaxIdentity:
    return failed("an identity is longer than " & $restrictionMaxIdentity & " bytes")
  B.putU16(s.len)
  for c in s:
    B.add uint8(ord(c))
  result = succeeded()

proc putAddress(B: var ByteSeq, a: SourceAddr) {.role: helper.} =
  ## B/a: family, the address bytes for that family, then the port.
  var
    i: int = 0
  B.add a.family
  case a.family
  of 4:
    B.add a.v4.a
    B.add a.v4.b
    B.add a.v4.c
    B.add a.v4.d
  of 6:
    while i < 16:
      B.add a.v6[i]
      i = i + 1
  else:
    discard
  B.putU16(int(a.port))

proc putAddresses(B: var ByteSeq, A: seq[SourceAddr]): Outcome {.role: helper.} =
  ## B/A: a count, then every address.
  if A.len > restrictionMaxRules:
    return failed("a list holds at most " & $restrictionMaxRules & " addresses")
  B.add uint8(A.len)
  for a in A:
    if a.family notin {0'u8, 4'u8, 6'u8}:
      return failed("an address family is not 0, 4 or 6")
    B.putAddress(a)
  result = succeeded()

proc readU8(A: openArray[uint8], o: var int, v: var int): bool {.
    role: sanitizer.} =
  ## A/o/v: one byte at o. False when there is none.
  if o >= A.len:
    return false
  v = int(A[o])
  o = o + 1
  result = true

proc readU16(A: openArray[uint8], o: var int, v: var int): bool {.
    role: sanitizer.} =
  ## A/o/v: two little-endian bytes at o. False when there are not two.
  if o + 2 > A.len:
    return false
  v = int(A[o]) or (int(A[o + 1]) shl 8)
  o = o + 2
  result = true

proc readText(A: openArray[uint8], o: var int): Answer[string] {.
    role: sanitizer.} =
  ## A/o: a u16 length and its bytes.
  var
    n: int = 0
    s: string = ""
  if not readU16(A, o, n):
    return failed("body ends inside a length")
  if n > restrictionMaxIdentity or o + n > A.len:
    return failed("body ends inside an identity")
  s = newString(n)
  for i in 0 ..< n:
    s[i] = char(A[o + i])
  o = o + n
  result = answer(s)

proc readAddress(A: openArray[uint8], o: var int): Answer[SourceAddr] {.
    role: sanitizer.} =
  ## A/o: one address.
  var
    a: SourceAddr = SourceAddr(family: 0)
    v: int = 0
    p: int = 0
  if not readU8(A, o, v):
    return failed("body ends before an address")
  case v
  of 0:
    discard
  of 4:
    if o + 4 > A.len:
      return failed("body ends inside an IPv4 address")
    a = SourceAddr(family: 4)
    a.v4 = (A[o], A[o + 1], A[o + 2], A[o + 3])
    o = o + 4
  of 6:
    if o + 16 > A.len:
      return failed("body ends inside an IPv6 address")
    a = SourceAddr(family: 6)
    for i in 0 ..< 16:
      a.v6[i] = A[o + i]
    o = o + 16
  else:
    return failed("address family " & $v & " is not 0, 4 or 6")
  if not readU16(A, o, p):
    return failed("body ends inside a port")
  a.port = uint16(p)
  result = answer(foldMapped(a))

proc readMembers(A: openArray[uint8], o: var int): Answer[seq[string]] {.
    role: sanitizer.} =
  ## A/o: a count, then that many identities.
  var
    n: int = 0
    L: seq[string] = @[]
  if not readU8(A, o, n):
    return failed("group body has no member count")
  for i in 0 ..< n:
    L.add readText(A, o).orReturn
  result = answer(L)

proc readAddresses(A: openArray[uint8], o: var int): Answer[seq[SourceAddr]] {.
    role: sanitizer.} =
  ## A/o: a count, then that many addresses.
  var
    n: int = 0
    L: seq[SourceAddr] = @[]
  if not readU8(A, o, n):
    return failed("body ends before an address count")
  if n > restrictionMaxRules:
    return failed("body has more than " & $restrictionMaxRules & " addresses")
  for i in 0 ..< n:
    L.add readAddress(A, o).orReturn
  result = answer(L)

## ------------------------------ the frame ------------------------------

proc sealRestrictionFrame*(S: var AmeSession, carrier: AmeCarrier,
    body: ByteSeq): ByteSeq {.role: orchestrator, tag: "ame|wire".} =
  ## S/carrier/body: one control frame on kind 0x17. Raises when the link
  ## cannot seal it, which the caller turns into a failed request.
  result = sealControlFrame(S, ampkRestriction, carrier, body)

proc sealListedUpdate*(S: var AmeSession, carrier: AmeCarrier,
    accept, reject: seq[SourceAddr]): ByteSeq {.role: orchestrator,
    tag: "ame|wire".} =
  ## accept/reject: the addresses THIS device accepts from and refuses.
  ## Raises when a list is too long.
  var
    body: ByteSeq = @[restrictionVersion, restrictionOpListed]
  putAddresses(body, accept).orRaise(ValueError)
  putAddresses(body, reject).orRaise(ValueError)
  result = sealRestrictionFrame(S, carrier, body)

proc sealAllowedUpdate*(S: var AmeSession, carrier: AmeCarrier,
    allowed: seq[SourceAddr]): ByteSeq {.role: orchestrator, tag: "ame|wire".} =
  ## allowed: the addresses that may reach THIS device. An empty list
  ## closes it to everyone. Raises when the list is too long.
  var
    body: ByteSeq = @[restrictionVersion, restrictionOpAllowed]
  putAddresses(body, allowed).orRaise(ValueError)
  result = sealRestrictionFrame(S, carrier, body)

proc sealGroupUpdate*(S: var AmeSession, carrier: AmeCarrier,
    members: seq[string]): ByteSeq {.role: orchestrator, tag: "ame|wire".} =
  ## members: the identities this ENDPOINT claims. Raises when too many or too
  ## long. The relay replaces this endpoint's links with exactly these.
  var
    body: ByteSeq = @[restrictionVersion, restrictionOpGroup]
    i: int = 0
  if members.len > restrictionMaxMembers:
    raise newException(ValueError, "a group update claims at most " &
      $restrictionMaxMembers & " members")
  body.add uint8(members.len)
  while i < members.len:
    body.putText(members[i]).orRaise(ValueError)
    i = i + 1
  result = sealRestrictionFrame(S, carrier, body)

proc sealRestrictionAck*(S: var AmeSession, carrier: AmeCarrier): ByteSeq {.
    role: orchestrator, tag: "ame|wire".} =
  ## The relay's answer: "applied".
  result = sealRestrictionFrame(S, carrier, @[restrictionAckVersion])

proc decodeRestrictionFrame*(A: openArray[uint8]): RestrictionUpdate {.
    role: sanitizer.} =
  ## A: the body of one kind-0x17 frame, already opened by the link.
  ## Nothing here raises: `ok` false and `err` say what was wrong.
  var
    o: int = 0
    v: int = 0
  if not readU8(A, o, v):
    return failed("restriction body is empty")
  if uint8(v) == restrictionAckVersion and A.len == 1:
    result.ack = true
    result.ok = true
    return
  if uint8(v) != restrictionVersion:
    return failed("restriction body has version " & $v)
  if not readU8(A, o, v):
    return failed("restriction body has no op")
  result.op = uint8(v)
  case result.op
  of restrictionOpListed:
    result.rules.accept = readAddresses(A, o).orReturn
    result.rules.reject = readAddresses(A, o).orReturn
  of restrictionOpAllowed:
    result.rules.allowed = readAddresses(A, o).orReturn
  of restrictionOpGroup:
    result.members = readMembers(A, o).orReturn
  else:
    return failed("restriction op " & $result.op & " is not one of 1, 2, 3")
  if o != A.len:
    return failed("restriction body has " & $(A.len - o) & " trailing bytes")
  result.ok = true

proc openRestrictionFrame*(S: var AmeSession, carrier: AmeCarrier,
    frame: openArray[uint8]): RestrictionUpdate {.role: orchestrator,
    tag: "ame|wire".} =
  ## S/carrier/frame: one AME frame of kind 0x17 from the neighbour on this link.
  var
    opened: ByteSeq = default(ByteSeq)
  try:
    opened = openControlFrame(S, frame, ampkRestriction, carrier).orReturn
    result = decodeRestrictionFrame(opened)
  except CatchableError as exc:
    result.err = exc.msg

proc openRestrictionAck*(S: var AmeSession, carrier: AmeCarrier,
    frame: openArray[uint8]): Outcome {.role: orchestrator,
    tag: "ame|wire".} =
  ## The relay's answer to an update: ok when it says applied.
  var
    u: RestrictionUpdate = openRestrictionFrame(S, carrier, frame)
  if not u.ok:
    return failed(u.err)
  if not u.ack:
    return failed("the relay did not say the update was applied")
  result.ok = true

## ------------------------------ persisting ------------------------------

proc putRules(B: var ByteSeq, R: ReachEntry): Outcome {.role: helper.} =
  ## B/R: the three lists of one connection.
  putAddresses(B, R.rules.accept).orReturn
  putAddresses(B, R.rules.reject).orReturn
  result = putAddresses(B, R.rules.allowed)

proc encodeBook*(B: RestrictionBook): Answer[ByteSeq] {.
    role: truthBuilder.} =
  ## B: the whole book, for a store to keep. decodeBook reads it back.
  ## Refused only when a list is over its limit, which the setters never allow.
  var
    body: ByteSeq = @[restrictionVersion]
  body.putU16(B.group.members.len)
  for m in B.group.members:
    body.putText(m).orReturn
  body.putU16(B.group.endpoints.len)
  for x in B.group.endpoints:
    body.putText(x).orReturn
  body.putU16(B.group.links.len)
  for l in B.group.links:
    body.putU16(int(l.member))
    body.putU16(int(l.endpoint))
  body.putU16(B.reach.len)
  for r in B.reach:
    body.putText(r.identity).orReturn
    body.putRules(r).orReturn
  result = answer(body)

proc readCount(A: openArray[uint8], o: var int, one, many: string): Answer[int] {.
    role: sanitizer.} =
  ## A/o: a count read from a saved book. one/many: what is counted. A saved book
  ## is a file somebody can edit, so its counts get the same ceiling the setters keep.
  var
    n: int = 0
  if not readU16(A, o, n):
    return failed("book ends before the " & one & " count")
  if n > restrictionMaxEntries:
    return failed("book holds more than " & $restrictionMaxEntries & " " & many)
  result = answer(n)

proc readLink(A: openArray[uint8], o: var int, B: RestrictionBook): Answer[GroupLink] {.
    role: sanitizer.} =
  ## A/o: one link. B: the book so far, whose member and endpoint it points at.
  var
    m: int = 0
    x: int = 0
  if not readU16(A, o, m) or not readU16(A, o, x):
    return failed("book ends inside a link")
  if m >= B.group.members.len or x >= B.group.endpoints.len:
    return failed("book has a link to a member or endpoint it does not hold")
  result = answer(GroupLink(member: uint16(m), endpoint: uint16(x)))

proc readReach(A: openArray[uint8], o: var int): Answer[ReachEntry] {.
    role: sanitizer.} =
  ## A/o: one connection and its three lists.
  var
    r: ReachEntry = ReachEntry()
  r.identity = readText(A, o).orReturn
  r.rules.accept = readAddresses(A, o).orReturn
  r.rules.reject = readAddresses(A, o).orReturn
  r.rules.allowed = readAddresses(A, o).orReturn
  result = answer(r)

proc decodeBook*(A: openArray[uint8]): Answer[RestrictionBook] {.
    role: sanitizer.} =
  ## A: bytes written by encodeBook. Every count is checked against the bytes,
  ## and every link against the member and endpoint lists it points into.
  var
    B: RestrictionBook = default(RestrictionBook)
    o: int = 1
  if A.len < 1 or A[0] != restrictionVersion:
    return failed("book has no version 1")
  for i in 0 ..< readCount(A, o, "member", "members").orReturn:
    B.group.members.add readText(A, o).orReturn
  for i in 0 ..< readCount(A, o, "endpoint", "endpoints").orReturn:
    B.group.endpoints.add readText(A, o).orReturn
  for i in 0 ..< readCount(A, o, "link", "links").orReturn:
    B.group.links.add readLink(A, o, B).orReturn
  for i in 0 ..< readCount(A, o, "connection", "connections").orReturn:
    B.reach.add readReach(A, o).orReturn
  if o != A.len:
    return failed("book has " & $(A.len - o) & " trailing bytes")
  result = answer(B)

proc isRestrictionFrame*(A: openArray[uint8]): bool {.role: parser.} =
  ## A: one datagram. True when its clear AME header says kind 0x17. Needs no
  ## key; the frame is still authenticated when it is opened.
  try:
    result = decodeAmeFrame(A).header.packetKind == ampkRestriction
  except CatchableError:
    result = false
