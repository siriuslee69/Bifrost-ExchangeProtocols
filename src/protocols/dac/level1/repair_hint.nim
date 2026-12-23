## ----------------------------------------------------------
## DAC Repair Hint <- receiver missing/corrupt shard request
## ----------------------------------------------------------

import ../../types
import ../types
import ../level0/body_codec
import ../../byte_codec
import runePragmas

const
  dacRepairHintFixedLen* = 24
  dacRepairHintAscii* = """
+--------------- Common DAC1 Envelope ----------------+
| Kind = RepairHint | Flags = IsRepair                 |
+----------+----------+----------+----------+----------+
| Package  | Group    | Missing  | Corrupt  | Wanted   |
| u64      | u32      | u16      | u16      | u16      |
+----------+----------+----------+----------+----------+
| GapMap   | Codec    | Reason   | Reserved            |
| n bytes  | u8       | u8       | 4 bytes             |
+----------+----------+----------+---------------------+
"""

proc initDacRepairHint*(packageId: uint64, groupId: uint32,
    missingCount, corruptCount, wantedCount: uint16, gapMap: ByteSeq,
    repairMode: DacRepairMode, reason: DacRepairReason): DacRepairHint {.role: configurator.} =
  ## packageId/groupId: repair group identity.
  ## missingCount/corruptCount/wantedCount: receiver repair counts.
  ## gapMap: compact missing/corrupt shard identity bitmap.
  ## repairMode/reason: desired repair mode and reason.
  if wantedCount == 0'u16:
    raise newException(ValueError, "DAC repair hint wanted count must be positive")
  if int(missingCount) + int(corruptCount) < int(wantedCount):
    raise newException(ValueError, "DAC repair hint counts cannot satisfy wanted count")
  if gapMap.len == 0:
    raise newException(ValueError, "DAC repair hint gap map must not be empty")
  result.packageId = packageId
  result.groupId = groupId
  result.missingCount = missingCount
  result.corruptCount = corruptCount
  result.wantedCount = wantedCount
  result.gapMap = gapMap
  result.repairMode = repairMode
  result.reason = reason

proc initDacRepairHint*(packageId: uint64, groupId: uint32,
    missingCount, corruptCount, wantedCount: uint16, repairMode: DacRepairMode,
    reason: DacRepairReason): DacRepairHint {.role: configurator.} =
  ## packageId/groupId/counts/repairMode/reason: repair hint fields.
  result = initDacRepairHint(packageId, groupId, missingCount, corruptCount,
    wantedCount, @[], repairMode, reason)

proc encodeDacRepairHint*(h: DacRepairHint): ByteSeq {.role: helper.} =
  ## h: repair hint body to encode.
  if h.gapMap.len == 0:
    raise newException(ValueError, "DAC repair hint gap map must not be empty")
  appendU64Le(result, h.packageId)
  appendU32Le(result, h.groupId)
  appendU16Le(result, h.missingCount)
  appendU16Le(result, h.corruptCount)
  appendU16Le(result, h.wantedCount)
  appendBytes(result, h.gapMap)
  result.add(uint8(ord(h.repairMode)))
  result.add(uint8(ord(h.reason)))
  appendDacZeroBytes(result, 4)

proc decodeDacRepairHint*(A: openArray[uint8]): DacRepairHint {.role: parser.} =
  ## A: repair hint body bytes.
  var
    gapLen: int = 0
  if A.len < dacRepairHintFixedLen:
    raise newException(ValueError, "DAC repair hint body too short")
  if not rangeIsZero(A, A.len - 4, 4):
    raise newException(ValueError, "DAC repair hint reserved bytes mismatch")
  gapLen = A.len - dacRepairHintFixedLen
  result = initDacRepairHint(readU64Le(A, 0), readU32Le(A, 8),
    readU16Le(A, 12), readU16Le(A, 14), readU16Le(A, 16),
    copySpan(A, 18, gapLen, "DAC body"), dacFromId[DacRepairMode](A[18 + gapLen]),
    dacFromId[DacRepairReason](A[19 + gapLen]))
