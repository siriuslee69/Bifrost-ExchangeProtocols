## -------------------------------------------------------------------------
## Enrollment token <- the enroller's signed admission, as bytes
## -------------------------------------------------------------------------
##
## One canonical encoding, used BOTH as the thing the enroller signs and as
## the thing that travels over the wire:
##
##   u8 version | u32+group | u32+memberKeyId | u64 serial
##   i64 validFrom | i64 validUntil | u32 proofCount | { u32+proof } ...
##
## The signed text is the domain label plus every field except the proofs:
##
##   "GROUP-ENROLL-v1" | version | group | memberKeyId | serial | window
##
## Every enroller slot signs and every slot must verify, so breaking one
## algorithm is not enough to forge an admission. This is the same key-stack
## rule the AME identity certificates use, reusing signAmeMessage and
## verifyAmeMessage rather than a second signature path.

import ../../types
import ../../ame/types
import ../../ame/level0/bytes
import ../../ame/level1/signatures
import ../../ame/level3/handshake_identity
import ../../byte_codec
import ../types
import runePragmas

## ╭⟢ the signed bytes

proc enrollmentBody(E: GroupEnrollment): ByteSeq {.role: truthBuilder.} =
  ## E: every field the enroller signs, in wire order, without the label.
  result.add(enrollmentVersion)
  appendHandshakeString(result, E.group)
  appendHandshakeString(result, E.memberKeyId)
  appendU64Le(result, E.serial)
  appendHandshakeI64(result, E.validFromUnix)
  appendHandshakeI64(result, E.validUntilUnix)

proc enrollmentSignedText(E: GroupEnrollment): ByteSeq {.role: truthBuilder.} =
  ## E: exactly the bytes the enroller's proofs cover.
  appendAmeLabel(result, enrollmentLabel)
  appendBytes(result, enrollmentBody(E))

## ╭⟢ issuing and judging

proc issueGroupEnrollment*(enroller: AmeAuthorityKey, group: string,
    member: AmeIdentityKey, serial: uint64,
    validFromUnix, validUntilUnix: int64): GroupEnrollment {.
    role: orchestrator, tag: "enrollment|appApi|cryptoBoundary".} =
  ## enroller/group/member/serial/timestamps: the signing enroller, the group
  ## name, the member's keys, a positive serial, and the inclusive validity
  ## window. Every enroller slot signs. This is the operator's own call, so a
  ## bad request raises rather than travelling to a stranger.
  var
    text: ByteSeq = @[]
    j: int = 0
  if group.len == 0 or group.len > enrollmentMaxGroupBytes:
    raise newException(ValueError, "enrollment group name is invalid")
  if serial == 0'u64:
    raise newException(ValueError, "enrollment serial must be positive")
  if validFromUnix < 0 or validUntilUnix <= validFromUnix:
    raise newException(ValueError, "enrollment validity range is invalid")
  if enroller.signingKeys.len == 0 or
      enroller.signingKeys.len != enroller.secretKeys.len:
    raise newException(ValueError, "enroller key stack is incomplete")
  if member.signingKeys.len == 0:
    raise newException(ValueError, "member has no public keys")
  result.group = group
  result.memberKeyId = ameIdentityKeyId(member.signingKeys)
  result.serial = serial
  result.validFromUnix = validFromUnix
  result.validUntilUnix = validUntilUnix
  text = enrollmentSignedText(result)
  while j < enroller.signingKeys.len:
    result.proofs.add(signAmeMessage(enroller.signingKeys[j].algorithm, text,
      enroller.secretKeys[j]))
    j = j + 1

proc verifyGroupEnrollment*(E: GroupEnrollment, root: AmeAuthorityRoot,
    nowUnix: int64): Outcome {.role: orchestrator,
    tag: "enrollment|cryptoBoundary".} =
  ## E/root/nowUnix: the admission, the pinned enroller public key, and a
  ## trusted clock. ok when every enroller slot verifies and the window holds.
  ## Nothing here raises: a stranger's bytes only ever earn an err.
  var
    text: ByteSeq = @[]
    i: int = 0
  if root.authority.len == 0 or root.signingKeys.len == 0:
    return failed("enroller root is incomplete")
  if E.group.len == 0 or E.memberKeyId.len != enrollmentKeyIdChars:
    return failed("enrollment identity is incomplete")
  if E.serial == 0'u64:
    return failed("enrollment serial must be positive")
  if E.proofs.len != root.signingKeys.len:
    return failed("enrollment proof count does not match the enroller")
  if E.validUntilUnix <= E.validFromUnix:
    return failed("enrollment validity range is invalid")
  if nowUnix < E.validFromUnix or nowUnix > E.validUntilUnix:
    return failed("enrollment is outside its validity period")
  text = enrollmentSignedText(E)
  try:
    while i < root.signingKeys.len:
      if not verifyAmeMessage(root.signingKeys[i].algorithm, text, E.proofs[i],
          root.signingKeys[i].publicKey):
        return failed("enrollment proof is invalid")
      i = i + 1
  except CatchableError as e:
    return failed("enrollment verification failed: " & e.msg)
  result = succeeded()

## ╭⟢ a text off the wire (shared with the roster codec next door)

proc takeEnrollText*(r: var WireReader, A: openArray[uint8]): string {.role: parser.} =
  ## r/A: a text with its u32 length in front.
  result = bytesToString(r.takeLarge(A, high(uint32)))

## ╭⟢ the wire form

proc encodeGroupEnrollment*(E: GroupEnrollment): ByteSeq {.role: dataWriter.} =
  ## E: the admission as wire bytes (version + fields + proofs).
  result = enrollmentBody(E)
  appendHandshakeProofs(result, E.proofs)

proc decodeGroupEnrollment*(A: openArray[uint8]): Answer[GroupEnrollment] {.
    role: parser.} =
  ## A: wire bytes. Refuses a truncated or over-sized token; never raises.
  var
    r: WireReader = wireReader("enrollment")
    E: GroupEnrollment = default(GroupEnrollment)
    count: uint32 = 0
  try:
    if r.takeU8(A) != enrollmentVersion:
      return failed("enrollment version is not supported")
    E.group = r.takeEnrollText(A)
    E.memberKeyId = r.takeEnrollText(A)
    E.serial = r.takeU64(A)
    E.validFromUnix = cast[int64](r.takeU64(A))
    E.validUntilUnix = cast[int64](r.takeU64(A))
    count = r.takeU32(A)
    if count > uint32(enrollmentMaxProofs):
      return failed("enrollment carries too many proofs")
    for i in 0 ..< int(count):
      E.proofs.add(r.takeLarge(A, high(uint32)))
  except ValueError as e:
    return failed(e.msg)
  if E.group.len > enrollmentMaxGroupBytes:
    return failed("enrollment group name is too long")
  result = answer(E)

## ╭⟢ the enroller key, for the operator's own keeping
##
##   u8 version | u32+name | u8 keyCount
##   { u8 alg, u32+publicKey, u32+secretKey } ...
##
## The secret half is written only by the operator CLI into a file the operator
## protects; it never travels to a peer.

proc encodeGroupEnroller*(e: AmeAuthorityKey): ByteSeq {.role: dataWriter,
    tag: "enrollment|cryptoBoundary".} =
  ## e: the enroller's name and full key stack, as bytes for local keeping.
  var
    i: int = 0
  if e.signingKeys.len == 0 or e.signingKeys.len != e.secretKeys.len:
    raise newException(ValueError, "enroller key stack is incomplete")
  result.add(enrollmentVersion)
  appendHandshakeString(result, e.name)
  result.add(uint8(e.signingKeys.len))
  while i < e.signingKeys.len:
    result.add(uint8(ord(e.signingKeys[i].algorithm)))
    appendLarge(result, e.signingKeys[i].publicKey)
    appendLarge(result, e.secretKeys[i])
    i = i + 1

proc takeSigningAlgorithm*(r: var WireReader, A: openArray[uint8]):
    AmeSignatureAlgorithm {.role: parser.} =
  ## r/A: one algorithm byte; an unknown one is refused.
  var
    alg: uint8 = r.takeU8(A)
  if alg < uint8(ord(low(AmeSignatureAlgorithm))) or
      alg > uint8(ord(high(AmeSignatureAlgorithm))):
    raise newException(ValueError, "enroller key algorithm is unknown")
  result = AmeSignatureAlgorithm(alg)

proc takeKeyCount*(r: var WireReader, A: openArray[uint8]): int {.role: parser.} =
  ## r/A: how many signing keys follow: at least one, at most `enrollmentMaxProofs`.
  result = int(r.takeU8(A))
  if result == 0 or result > enrollmentMaxProofs:
    raise newException(ValueError, "enroller signing-key count is invalid")

proc decodeGroupEnroller*(A: openArray[uint8]): Answer[AmeAuthorityKey] {.
    role: parser,
    tag: "enrollment|cryptoBoundary".} =
  ## A: enroller bytes. Refuses a truncated or over-sized key; never raises.
  var
    r: WireReader = wireReader("enroller key")
    e: AmeAuthorityKey = default(AmeAuthorityKey)
    one: AmeIdentitySigningKey = default(AmeIdentitySigningKey)
  try:
    if r.takeU8(A) != enrollmentVersion:
      return failed("enroller version is not supported")
    e.name = r.takeEnrollText(A)
    for i in 0 ..< r.takeKeyCount(A):
      one.algorithm = r.takeSigningAlgorithm(A)
      one.publicKey = r.takeLarge(A, high(uint32))
      e.signingKeys.add(one)
      e.secretKeys.add(r.takeLarge(A, high(uint32)))
  except ValueError as exc:
    return failed(exc.msg)
  result = answer(e)