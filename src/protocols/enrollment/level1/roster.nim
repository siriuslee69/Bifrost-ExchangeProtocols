## -------------------------------------------------------------------------
## Enrollment roster <- who is a member: two lists and the enroller's pin
## -------------------------------------------------------------------------
##
##   a key is a member of group G when
##     it is in the predefined list, OR
##     the operator added it, OR
##     it holds a valid enroller-signed enrollment naming (G, that key)
##
## The roster touches no disk. encodeGroupRoster / decodeGroupRoster turn it
## into bytes so a caller (the operator CLI, or Nebel) can keep it. The
## predefined list is configuration; the CLI only edits the added list.

import ../../types
import ../../ame/types
import ../../ame/level0/bytes
import ../../ame/level3/handshake_identity
import ../../byte_codec
import ../types
import ../level0/token
import runePragmas

## ╭⟢ building and editing

proc initGroupRoster*(enroller: AmeAuthorityRoot,
    predefined: openArray[string] = []): GroupRoster {.role: configurator.} =
  ## enroller/predefined: the pinned enroller public key, and the key ids
  ## admitted without a token.
  var
    i: int = 0
  result.enroller = enroller
  while i < predefined.len:
    result.predefined.add(predefined[i])
    i = i + 1

proc rosterHasKey*(R: GroupRoster, keyId: string): bool {.role: parser.} =
  ## R/keyId: true when either list names this key.
  result = keyId in R.predefined or keyId in R.added

proc addRosterKey*(R: var GroupRoster, keyId: string): Outcome {.
    role: actor, tag: "enrollment|appApi".} =
  ## R/keyId: the operator admits this key by hand. ok when added, else err
  ## says why nothing changed.
  if keyId.len != enrollmentKeyIdChars:
    return failed("a key id is " & $enrollmentKeyIdChars &
      " hex characters")
  if rosterHasKey(R, keyId):
    return failed("key is already in the roster")
  if R.added.len >= enrollmentMaxKeys:
    return failed("the roster holds at most " & $enrollmentMaxKeys &
      " added keys")
  R.added.add(keyId)
  result = succeeded()

proc removeRosterKey*(R: var GroupRoster, keyId: string): Outcome {.
    role: actor, tag: "enrollment|appApi".} =
  ## R/keyId: the operator takes this key out of the added list. The
  ## predefined list is configuration and is not edited here.
  var
    i: int = 0
  while i < R.added.len:
    if R.added[i] == keyId:
      R.added.delete(i)
      return succeeded()
    i = i + 1
  result = failed("key is not in the added list")

## ╭⟢ the membership question

proc groupMemberAllowed*(R: GroupRoster, group: string,
    memberKeys: openArray[AmeIdentitySigningKey], E: GroupEnrollment,
    nowUnix: int64): Outcome {.role: orchestrator,
    tag: "enrollment|appApi".} =
  ## R/group/memberKeys/E/nowUnix: is this key a member of this group? The
  ## lists admit it directly; otherwise a valid enrollment must name this
  ## group and this very key. E may be empty (no token presented).
  var
    keyId: string = ameIdentityKeyId(memberKeys)
  if rosterHasKey(R, keyId):
    return succeeded()
  if E.proofs.len == 0:
    return failed("key is not in the roster and no enrollment was presented")
  if E.group != group:
    return failed("enrollment names a different group")
  if E.memberKeyId != keyId:
    return failed("enrollment names a different key")
  result = verifyGroupEnrollment(E, R.enroller, nowUnix)

## ╭⟢ the saved form
##
##   u8 version | u32+enrollerName
##   u8 keyCount | { u8 alg, u32+publicKey } ...
##   u32 predefinedCount | { u32+keyId } ...
##   u32 addedCount | { u32+keyId } ...

proc appendRosterKeyList(A: var ByteSeq, K: openArray[string]) {.
    role: dataWriter.} =
  ## A/K: destination and one u32-counted list of key ids.
  var
    i: int = 0
  appendU32Le(A, uint32(K.len))
  while i < K.len:
    appendHandshakeString(A, K[i])
    i = i + 1

proc appendRosterSigningKeys(A: var ByteSeq,
    K: openArray[AmeIdentitySigningKey]) {.role: dataWriter.} =
  ## A/K: destination and the enroller's ordered public-key stack.
  var
    i: int = 0
  if K.len == 0 or K.len > enrollmentMaxProofs:
    raise newException(ValueError, "enroller signing-key count is invalid")
  A.add(uint8(K.len))
  while i < K.len:
    A.add(uint8(ord(K[i].algorithm)))
    appendLarge(A, K[i].publicKey)
    i = i + 1

proc encodeGroupRoster*(R: GroupRoster): ByteSeq {.role: dataWriter.} =
  ## R: the roster as bytes, so a caller can keep it.
  result.add(enrollmentVersion)
  appendHandshakeString(result, R.enroller.authority)
  appendRosterSigningKeys(result, R.enroller.signingKeys)
  appendRosterKeyList(result, R.predefined)
  appendRosterKeyList(result, R.added)

proc takeRosterKeyList(r: var WireReader, A: openArray[uint8]): seq[string] {.
    role: parser.} =
  ## r/A: one u32-counted list of key ids; an over-sized count is refused before
  ## anything is read.
  var
    n: uint32 = r.takeU32(A)
  result = @[]
  if n > uint32(enrollmentMaxKeys):
    raise newException(ValueError, "roster keeps too many keys in one list")
  for i in 0 ..< int(n):
    result.add(r.takeEnrollText(A))

proc takeRosterSigningKey(r: var WireReader, A: openArray[uint8]):
    AmeIdentitySigningKey {.role: parser.} =
  ## r/A: one algorithm byte and its public key.
  result.algorithm = r.takeSigningAlgorithm(A)
  result.publicKey = r.takeLarge(A, high(uint32))

proc decodeGroupRoster*(A: openArray[uint8]): Answer[GroupRoster] {.
    role: parser.} =
  ## A: roster bytes. Refuses a truncated or over-sized roster; never raises.
  var
    r: WireReader = wireReader("enrollment roster")
    R: GroupRoster = default(GroupRoster)
  try:
    if r.takeU8(A) != enrollmentVersion:
      return failed("roster version is not supported")
    R.enroller.authority = r.takeEnrollText(A)
    for i in 0 ..< r.takeKeyCount(A):
      R.enroller.signingKeys.add(r.takeRosterSigningKey(A))
    R.predefined = r.takeRosterKeyList(A)
    R.added = r.takeRosterKeyList(A)
  except ValueError as e:
    return failed(e.msg)
  result = answer(R)