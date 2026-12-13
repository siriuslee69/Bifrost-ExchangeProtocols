## -------------------------------------------------------------------------
## FOMKE State Codec <- strict bounded ratchet checkpoint serialization
## -------------------------------------------------------------------------

import ../../types
import ../../ame/types
import ../../ame/level0/bytes
import ../../ame/level1/exchange_paths
import ../../ame/level1/exchange_wire
import ../../ame/level1/suites
import ../types
import ../level0/xhkdf
import ../level1/chain
import ./wire
import ../../byte_codec
import runePragmas

const
  fomkeStateMagic = [uint8('F'), uint8('S'), uint8('R')]
  fomkeStateVersion = 5'u8
    ## 3 added the next secret (NS) after the two lanes, and the candidate
    ## NS after the two candidate lanes. 5 reads that field as the tight key
    ## (TK) and adds the two jump counters just before the pending flag -- a 4
    ## would load its NS as a TK and derive keys the peer does not have.

proc requireStateBytes(A: openArray[uint8], cursor, count: int) {.role: parser,
    tag: "fomke|parsing|validation".} =
  ## A/cursor/count: bounded source window required by the state decoder.
  if cursor < 0 or count < 0 or cursor > A.len - count:
    raise newException(ValueError, "FOMKE state is truncated")

proc readStateU8(A: openArray[uint8], cursor: var int): uint8 {.role: parser,
    tag: "fomke|parsing".} =
  ## A/cursor: consume one byte.
  requireStateBytes(A, cursor, 1)
  result = A[cursor]
  cursor = cursor + 1

proc readStateU32(A: openArray[uint8], cursor: var int): uint32 {.role: parser,
    tag: "fomke|parsing".} =
  ## A/cursor: consume one little-endian u32.
  requireStateBytes(A, cursor, 4)
  result = uint32(A[cursor]) or (uint32(A[cursor + 1]) shl 8) or
    (uint32(A[cursor + 2]) shl 16) or (uint32(A[cursor + 3]) shl 24)
  cursor = cursor + 4

proc readStateU64(A: openArray[uint8], cursor: var int): uint64 {.role: parser,
    tag: "fomke|parsing".} =
  ## A/cursor: consume one little-endian u64.
  var
    i: int = 0
  requireStateBytes(A, cursor, 8)
  while i < 8:
    result = result or (uint64(A[cursor + i]) shl (8 * i))
    i = i + 1
  cursor = cursor + 8

proc readStateField(A: openArray[uint8], cursor: var int,
    maximum: uint32 = fomkeMaxStateBytes): ByteSeq {.role: parser,
    tag: "fomke|parsing".} =
  ## A/cursor/maximum: consume one bounded length-prefixed byte field.
  var
    count: int = 0
  count = checkedAmeWireLen(readStateU32(A, cursor), maximum,
    "FOMKE state field")
  requireStateBytes(A, cursor, count)
  if count > 0:
    result = @A[cursor ..< cursor + count]
  cursor = cursor + count

proc decodeStateEnum[T: enum](v: uint8, what: string): T {.role: parser,
    tag: "fomke|parsing", inline.} =
  ## v: the stable byte read back out of a saved FOMKE state.
  ## what: the field's name, used only to word the refusal.
  ##
  ## Unlike the DAC enums, these do not all start at 0x00 -- FomkeRole and
  ## FomkeLane are numbered from 0x01 -- so the byte is NOT the ordinal and
  ## must be matched against the declared values rather than cast:
  ##
  ##   FomkeRole   0x01 frInitiator   0x02 frResponder    (0x00 invalid)
  ##   FomkeLane   0x01 flLane1       0x02 flLane2        (0x00 invalid)
  ##   XhkdfMode  0x00 xhSequential 0x01 xhMemoryMixed
  ##
  ## Casting instead would quietly accept 0x00 as a role and a lane.
  for e in T:
    if v == uint8(ord(e)):
      return e
  raise newException(ValueError, "FOMKE state " & what & " is invalid")

proc decodeStateRole(v: uint8): FomkeRole {.role: parser,
    tag: "fomke|parsing".} =
  ## v: stable local FOMKE endpoint role.
  result = decodeStateEnum[FomkeRole](v, "role")

proc decodeStateLane(v: uint8): FomkeLane {.role: parser,
    tag: "fomke|parsing".} =
  ## v: stable FOMKE lane identifier.
  result = decodeStateEnum[FomkeLane](v, "lane")

proc decodeStateKdfMode(v: uint8): XhkdfMode {.role: parser,
    tag: "fomke|parsing".} =
  ## v: stable XHKDF mode identifier.
  result = decodeStateEnum[XhkdfMode](v, "KDF mode")

proc decodeStateTagLen(v: uint8): AmeAuthTagLen {.role: parser,
    tag: "fomke|parsing".} =
  ## v: stable agreed authentication-tag length.
  result = ameAuthTagLenFromId(v)

proc readStateChain(A: openArray[uint8], cursor: var int): FomkeChainState {.
    role: parser, tag: "cryptoBoundary|fomke|parsing".} =
  ## A/cursor: consume one directional chain.
  result.chainKey = readStateField(A, cursor, fomkeChainKeyBytes.uint32)
  result.nextIndex = readStateU64(A, cursor)
  if result.chainKey.len != fomkeChainKeyBytes:
    raise newException(ValueError, "FOMKE state chain key length is invalid")

proc readStateSkipped(A: openArray[uint8], cursor: var int,
    epoch: uint32): FomkeSkippedKey {.
    role: parser,
    tag: "cryptoBoundary|fomke|parsing".} =
  ## A/cursor/epoch: consume one skipped key belonging to this state.
  result.epoch = readStateU32(A, cursor)
  result.index = readStateU64(A, cursor)
  result.lane = decodeStateLane(readStateU8(A, cursor))
  result.keyMaterial = readStateField(A, cursor,
    fomkeMessageKeyBytes.uint32)
  if result.epoch != epoch or
      result.keyMaterial.len != fomkeMessageKeyBytes:
    raise newException(ValueError, "FOMKE skipped state is invalid")

proc appendStateField(A: var ByteSeq, B: openArray[uint8]) {.
    role: dataWriter, tag: "fomke|write".} =
  ## A/B: append one bounded length-prefixed byte field.
  if uint64(B.len) > uint64(fomkeMaxStateBytes):
    raise newException(ValueError, "FOMKE state field exceeds its limit")
  appendU32Le(A, uint32(B.len))
  appendBytes(A, B)

proc appendStateSkipped(A: var ByteSeq, K: FomkeSkippedKey) {.
    role: dataWriter, tag: "cryptoBoundary|fomke|write".} =
  ## A/K: append one skipped message key record.
  appendU32Le(A, K.epoch)
  appendU64Le(A, K.index)
  A.add(uint8(ord(K.lane)))
  appendStateField(A, K.keyMaterial)

proc validateDecodedPending(S: FomkeState) {.role: parser,
    tag: "exchange|fomke|validation".} =
  ## S: decoded pending transition checked against current state.
  if not S.pending.active:
    return
  if S.pending.commit.baseEpoch != S.epoch or
      S.pending.commit.targetEpoch != S.epoch + 1'u32:
    raise newException(ValueError, "FOMKE pending epoch is invalid")
  if S.pending.candidateLane1.chainKey.len != fomkeChainKeyBytes or
      S.pending.candidateLane2.chainKey.len != fomkeChainKeyBytes or
      S.pending.candidateTightKey.len != fomkeTightKeyBytes:
    raise newException(ValueError, "FOMKE pending chain is invalid")

proc appendStateChain(A: var ByteSeq, C: FomkeChainState) {.
    role: dataWriter, tag: "cryptoBoundary|fomke|write".} =
  ## A/C: append one directional chain key and next index.
  appendStateField(A, C.chainKey)
  appendU64Le(A, C.nextIndex)

proc encodeFomkeState*(S: FomkeState): ByteSeq {.role: dataWriter,
    tag: "appApi|codecBoundary|cryptoBoundary|fomke|write".} =
  ## S: complete secret ratchet state for encrypted checkpoint storage only.
  var
    algorithms: ByteSeq = @[]
    commit: ByteSeq = @[]
    i: int = 0
  validateFomkeState(S)
  validateDecodedPending(S)
  appendBytes(result, fomkeStateMagic)
  result.add(fomkeStateVersion)
  result.add(uint8(ord(S.role)))
  result.add(uint8(ord(S.tagLen)))
  appendU32Le(result, S.epoch)
  algorithms = encodeAmeKemAlgorithms(S.algorithms)
  appendStateField(result, algorithms)
  appendStateField(result, encodeAmeSuiteLayout(S.layout))
  appendStateField(result, encodeAmeMaskTier(S.tier))
  appendStateChain(result, S.lane1)
  appendStateChain(result, S.lane2)
  appendStateField(result, S.tightKey)
  appendU32Le(result, S.reorderWindow)
  appendU32Le(result, S.reorderCeiling)
  appendU32Le(result, S.orderedRun)
  result.add(uint8(ord(S.kdf.mode)))
  appendU32Le(result, S.kdf.rounds)
  appendU64Le(result, S.kdf.blockIndex)
  appendU32Le(result, S.kdf.memoryBlocks)
  result.add(xhkdfBranchMask(S.kdf.branches))
  appendU32Le(result, uint32(S.skipped.len))
  while i < S.skipped.len:
    appendStateSkipped(result, S.skipped[i])
    i = i + 1
  appendU32Le(result, S.sendJumps)
  appendU32Le(result, S.recvJumps)
  result.add(if S.pending.active: 1'u8 else: 0'u8)
  if S.pending.active:
    commit = encodeFomkeUpgradeCommit(S.pending.commit)
    appendStateField(result, commit)
    appendStateChain(result, S.pending.candidateLane1)
    appendStateChain(result, S.pending.candidateLane2)
    appendStateField(result, S.pending.candidateTightKey)
  if uint64(result.len) > uint64(fomkeMaxStateBytes):
    raise newException(ValueError, "FOMKE encoded state exceeds its limit")

proc decodeFomkeState*(A: openArray[uint8]): FomkeState {.role: parser,
    tag: "appApi|codecBoundary|cryptoBoundary|fomke|parsing".} =
  ## A: strict bounded plaintext state from an authenticated checkpoint.
  var
    algorithms: ByteSeq = @[]
    layout: ByteSeq = @[]
    tier: ByteSeq = @[]
    commit: ByteSeq = @[]
    count: uint32 = 0'u32
    pendingFlag: uint8 = 0'u8
    cursor: int = 0
    i: uint32 = 0'u32
  if A.len < 6 or uint64(A.len) > uint64(fomkeMaxStateBytes):
    raise newException(ValueError, "FOMKE state length is invalid")
  requireStateBytes(A, 0, 4)
  if A[0 .. 2] != fomkeStateMagic:
    raise newException(ValueError, "FOMKE state identity mismatch")
  if A[3] != fomkeStateVersion:
    raise newException(ValueError, "FOMKE state version mismatch")
  cursor = 4
  result.role = decodeStateRole(readStateU8(A, cursor))
  result.tagLen = decodeStateTagLen(readStateU8(A, cursor))
  result.epoch = readStateU32(A, cursor)
  algorithms = readStateField(A, cursor, uint32(ameMaxAlgorithmSlots + 1))
  result.algorithms = decodeAmeKemAlgorithms(algorithms)
  layout = readStateField(A, cursor, 256'u32)
  result.layout = decodeAmeSuiteLayout(layout)
  tier = readStateField(A, cursor, 32'u32)
  result.tier = decodeAmeMaskTier(result.layout, tier)
  result.lane1 = readStateChain(A, cursor)
  result.lane2 = readStateChain(A, cursor)
  result.tightKey = readStateField(A, cursor, fomkeTightKeyBytes.uint32)
  result.reorderWindow = readStateU32(A, cursor)
  result.reorderCeiling = readStateU32(A, cursor)
  result.orderedRun = readStateU32(A, cursor)
  result.kdf.mode = decodeStateKdfMode(readStateU8(A, cursor))
  result.kdf.rounds = readStateU32(A, cursor)
  result.kdf.blockIndex = readStateU64(A, cursor)
  result.kdf.memoryBlocks = readStateU32(A, cursor)
  result.kdf.branches = xhkdfBranchesFromMask(readStateU8(A, cursor))
  discard initXhkdfConfig(result.kdf.rounds, result.kdf.blockIndex,
    result.kdf.mode, result.kdf.memoryBlocks, result.kdf.branches)
  count = readStateU32(A, cursor)
  ## The cache is capped by the CEILING, not by the moving window -- see
  ## `acquireFomkeInboundKey`. A lane that narrowed its window while still
  ## holding keys is a valid state and must survive a checkpoint.
  if count > result.reorderCeiling or count > fomkeMaxReorderWindow:
    raise newException(ValueError, "FOMKE skipped state exceeds its limit")
  while i < count:
    result.skipped.add(readStateSkipped(A, cursor, result.epoch))
    i = i + 1'u32
  result.sendJumps = readStateU32(A, cursor)
  result.recvJumps = readStateU32(A, cursor)
  pendingFlag = readStateU8(A, cursor)
  if pendingFlag > 1'u8:
    raise newException(ValueError, "FOMKE pending state flag is invalid")
  result.pending.active = pendingFlag == 1'u8
  if result.pending.active:
    commit = readStateField(A, cursor, 256'u32)
    result.pending.commit = decodeFomkeUpgradeCommit(commit)
    result.pending.candidateLane1 = readStateChain(A, cursor)
    result.pending.candidateLane2 = readStateChain(A, cursor)
    result.pending.candidateTightKey = readStateField(A, cursor,
      fomkeTightKeyBytes.uint32)
  if cursor != A.len:
    raise newException(ValueError, "FOMKE state has trailing bytes")
  validateFomkeState(result)
  validateDecodedPending(result)
