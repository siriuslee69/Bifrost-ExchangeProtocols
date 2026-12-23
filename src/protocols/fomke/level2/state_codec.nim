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

proc readStateChain(r: var WireReader, A: openArray[uint8]): FomkeChainState {.
    role: parser, tag: "cryptoBoundary|fomke|parsing".} =
  ## r/A: one directional chain.
  result.chainKey = r.takeLarge(A, fomkeChainKeyBytes.uint32)
  result.nextIndex = r.takeU64(A)
  if result.chainKey.len != fomkeChainKeyBytes:
    raise newException(ValueError, "FOMKE state chain key length is invalid")

proc readStateSkipped(r: var WireReader, A: openArray[uint8],
    epoch: uint32): FomkeSkippedKey {.
    role: parser,
    tag: "cryptoBoundary|fomke|parsing".} =
  ## r/A/epoch: one skipped key belonging to this state.
  result.epoch = r.takeU32(A)
  result.index = r.takeU64(A)
  result.lane = decodeStateEnum[FomkeLane](r.takeU8(A), "lane")
  result.keyMaterial = r.takeLarge(A, fomkeMessageKeyBytes.uint32)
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
    r: WireReader = wireReader("FOMKE state", 4)
    i: uint32 = 0'u32
  if A.len < 6 or uint64(A.len) > uint64(fomkeMaxStateBytes):
    raise newException(ValueError, "FOMKE state length is invalid")
  if A[0 .. 2] != fomkeStateMagic:
    raise newException(ValueError, "FOMKE state identity mismatch")
  if A[3] != fomkeStateVersion:
    raise newException(ValueError, "FOMKE state version mismatch")
  result.role = decodeStateEnum[FomkeRole](r.takeU8(A), "role")
  result.tagLen = ameAuthTagLenFromId(r.takeU8(A))
  result.epoch = r.takeU32(A)
  algorithms = r.takeLarge(A, uint32(ameMaxAlgorithmSlots + 1))
  result.algorithms = decodeAmeKemAlgorithms(algorithms)
  layout = r.takeLarge(A, 256'u32)
  result.layout = decodeAmeSuiteLayout(layout)
  tier = r.takeLarge(A, 32'u32)
  result.tier = decodeAmeMaskTier(result.layout, tier)
  result.lane1 = r.readStateChain(A)
  result.lane2 = r.readStateChain(A)
  result.tightKey = r.takeLarge(A, fomkeTightKeyBytes.uint32)
  result.reorderWindow = r.takeU32(A)
  result.reorderCeiling = r.takeU32(A)
  result.orderedRun = r.takeU32(A)
  result.kdf.mode = decodeStateEnum[XhkdfMode](r.takeU8(A),
    "KDF mode")
  result.kdf.rounds = r.takeU32(A)
  result.kdf.blockIndex = r.takeU64(A)
  result.kdf.memoryBlocks = r.takeU32(A)
  result.kdf.branches = xhkdfBranchesFromMask(r.takeU8(A))
  discard initXhkdfConfig(result.kdf.rounds, result.kdf.blockIndex,
    result.kdf.mode, result.kdf.memoryBlocks, result.kdf.branches)
  count = r.takeU32(A)
  ## The cache is capped by the CEILING, not by the moving window -- see
  ## `acquireFomkeInboundKey`. A lane that narrowed its window while still
  ## holding keys is a valid state and must survive a checkpoint.
  if count > result.reorderCeiling or count > fomkeMaxReorderWindow:
    raise newException(ValueError, "FOMKE skipped state exceeds its limit")
  while i < count:
    result.skipped.add(r.readStateSkipped(A, result.epoch))
    i = i + 1'u32
  result.sendJumps = r.takeU32(A)
  result.recvJumps = r.takeU32(A)
  pendingFlag = r.takeU8(A)
  if pendingFlag > 1'u8:
    raise newException(ValueError, "FOMKE pending state flag is invalid")
  result.pending.active = pendingFlag == 1'u8
  if result.pending.active:
    commit = r.takeLarge(A, 256'u32)
    result.pending.commit = decodeFomkeUpgradeCommit(commit)
    result.pending.candidateLane1 = r.readStateChain(A)
    result.pending.candidateLane2 = r.readStateChain(A)
    result.pending.candidateTightKey = r.takeLarge(A, fomkeTightKeyBytes.uint32)
  if not r.atEnd(A):
    raise newException(ValueError, "FOMKE state has trailing bytes")
  validateFomkeState(result)
  validateDecodedPending(result)
