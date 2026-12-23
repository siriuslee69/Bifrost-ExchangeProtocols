## ----------------------------------------------------------------------
## DAC Shard <- one piece of a package: original data, parity, or repair
## ----------------------------------------------------------------------
##
## Def. 1 (shard): one piece of a package on the wire. Three kinds share
##   one shape; only the fourth field differs:
##
##   kind     message         u64      u32    u16      4th field        rest
##   ───────  ──────────────  ───────  ─────  ───────  ───────────────  ───────
##   data     PackageChunk    package  group  chunk    offset   (u32)   n bytes
##   parity   ParityShard     package  group  shard    codec    (u8)    n bytes
##   repair   RepairChunk     package  group  chunk    source   (u8)    n bytes
##
##   header   data 18 bytes, parity 15, repair 15; little-endian throughout
##
## The message kind on the wire (dacShardMessage) says which kind follows, so
## the bytes are the same as when these were three types.

import ../../types
import ../types
import ../level0/body_codec
import ../../byte_codec
import runePragmas

const
  dacShardHeaderLen*: array[DacShardKind, int] = [18, 15, 15]
    ## Bytes before the payload, per kind (Def. 1).
  dacShardMessage*: array[DacShardKind, DacMessageKind] = [
    dmkPackageChunk, dmkParityShard, dmkRepairChunk]
    ## The DAC message kind each shard kind travels as.
  dacShardWord: array[DacShardKind, string] = [
    "DAC package chunk", "DAC parity shard", "DAC repair chunk"]
    ## How a refusal names each kind.

proc dataShard*(packageId: uint64, groupId: uint32, chunkId: uint16,
    offset: uint32, payload: openArray[uint8]): DacShard {.
    role: configurator.} =
  ## packageId/groupId/chunkId: where it sits. offset: its first byte in the
  ## package. payload: the original bytes.
  result = DacShard(kind: dskData, packageId: packageId, groupId: groupId,
    index: chunkId, offset: offset, payload: @payload)

proc parityShard*(packageId: uint64, groupId: uint32, shardId: uint16,
    repairMode: DacRepairMode, payload: openArray[uint8]): DacShard {.
    role: configurator.} =
  ## packageId/groupId/shardId: where it sits. repairMode: the parity codec.
  ## payload: the parity bytes.
  result = DacShard(kind: dskParity, packageId: packageId, groupId: groupId,
    index: shardId, repairMode: repairMode, payload: @payload)

proc repairShard*(packageId: uint64, groupId: uint32, chunkId: uint16,
    source: DacRepairSource, payload: openArray[uint8]): DacShard {.
    role: configurator.} =
  ## packageId/groupId/chunkId: which chunk it repairs. source: how it was
  ## made. payload: the repair bytes.
  result = DacShard(kind: dskRepair, packageId: packageId, groupId: groupId,
    index: chunkId, source: source, payload: @payload)

proc encodeDacShard*(s: DacShard): ByteSeq {.role: dataWriter.} =
  ## s: one shard. Its body bytes (Def. 1).
  if s.kind == dskParity and s.repairMode == drmNone:
    raise newException(ValueError, "DAC parity shard must declare a repair mode")
  result = @[]
  appendU64Le(result, s.packageId)
  appendU32Le(result, s.groupId)
  appendU16Le(result, s.index)
  case s.kind
  of dskData: appendU32Le(result, s.offset)
  of dskParity: result.add(uint8(ord(s.repairMode)))
  of dskRepair: result.add(uint8(ord(s.source)))
  appendBytes(result, s.payload)

proc decodeDacShard*(kind: DacShardKind, A: openArray[uint8]): DacShard {.
    role: parser.} =
  ## kind: what the message kind said. A: the body bytes.
  var
    r: WireReader = wireReader(dacShardWord[kind])
  if A.len < dacShardHeaderLen[kind]:
    raise newException(ValueError, dacShardWord[kind] & " body too short")
  result = DacShard(kind: kind)
  result.packageId = r.takeU64(A)
  result.groupId = r.takeU32(A)
  result.index = r.takeU16(A)
  case kind
  of dskData: result.offset = r.takeU32(A)
  of dskParity: result.repairMode = dacFromId[DacRepairMode](r.takeU8(A))
  of dskRepair: result.source = dacFromId[DacRepairSource](r.takeU8(A))
  result.payload = r.takeFixed(A, A.len - r.pos)
  if kind == dskParity and result.repairMode == drmNone:
    raise newException(ValueError, "DAC parity shard must declare a repair mode")
