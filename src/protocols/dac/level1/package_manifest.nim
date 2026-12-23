## ------------------------------------------------------------
## DAC Package Manifest <- package layout and digest preflight
## ------------------------------------------------------------

import ../../types
import ../types
import ../level0/defaults
import ../level0/body_codec
import ../../byte_codec
import runePragmas

const
  dacPackageManifestLen* = 59
  dacPackageManifestAscii* = """
+--------------- Common DAC1 Envelope ----------------+
| Kind = PackageManifest | Flags = NeedsAck            |
+----------+----------+----------+----------+----------+
| Package  | Class    | ChunkSz | DataCnt  | ParityCt |
| u64      | u8       | u16     | u16      | u16      |
+----------+----------+----------+----------+----------+
| GroupSz  | Codec    | Digest  | TotalLen | NameLen  |
| u16      | u8       | 32 byte | u64      | u8       |
+----------+----------+----------+----------+----------+
"""

proc dacChunkCount(totalLen: uint64, chunkBytes: uint16): uint16 {.role: math.} =
  ## totalLen: total package bytes.
  ## chunkBytes: chunk byte width.
  var
    chunks: uint64 = 0'u64
  if chunkBytes == 0'u16:
    raise newException(ValueError, "DAC manifest chunk size must be positive")
  if totalLen == 0'u64:
    return 0'u16
  chunks = (totalLen + uint64(chunkBytes) - 1'u64) div uint64(chunkBytes)
  if chunks > uint64(high(uint16)):
    raise newException(ValueError, "DAC manifest chunk count exceeds u16")
  result = uint16(chunks)

proc initDacPackageManifest*(packageId: uint64, c: DacTransferClass,
    d: DacScenarioDefaults, totalLen: uint64,
    digest: array[32, uint8]): DacPackageManifest {.role: configurator.} =
  ## packageId: logical package id.
  ## c: vertical transfer class.
  ## d: active DAC defaults.
  ## totalLen: plaintext or ciphertext package bytes.
  ## digest: package digest bound to this manifest.
  var
    groupSize: uint32 = 0'u32
  if not validateDacDefaults(d):
    raise newException(ValueError, "DAC defaults are invalid")
  if isAllZero(digest):
    raise newException(ValueError, "DAC manifest digest must not be all zero")
  groupSize = uint32(d.dataShards) + uint32(d.parityShards)
  if groupSize == 0'u32 or groupSize > uint32(high(uint16)):
    raise newException(ValueError,
      "DAC manifest group size must be an integer from 1 to " & $high(uint16))
  result.packageId = packageId
  result.transferClass = c
  result.chunkBytes = d.chunkBytes
  result.dataCount = dacChunkCount(totalLen, d.chunkBytes)
  result.parityCount = d.parityShards
  result.groupSize = uint16(groupSize)
  result.repairMode = d.repairMode
  result.digest = digest
  result.totalLen = totalLen
  result.nameLen = 0'u8

proc validateDacPackageManifest*(m: DacPackageManifest): bool {.role: parser.} =
  ## m: decoded or caller-built manifest to validate before use.
  var
    expectedChunks: uint16 = 0'u16
  if isAllZero(m.digest):
    return false
  if m.chunkBytes == 0'u16 or m.groupSize == 0'u16:
    return false
  try:
    expectedChunks = dacChunkCount(m.totalLen, m.chunkBytes)
  except CatchableError:
    return false
  if expectedChunks != m.dataCount:
    return false
  if m.repairMode == drmNone:
    return m.parityCount == 0'u16
  result = m.parityCount > 0'u16 and m.groupSize > m.parityCount

proc encodeDacPackageManifest*(m: DacPackageManifest): ByteSeq {.role: helper.} =
  ## m: package manifest body to encode.
  if not validateDacPackageManifest(m):
    raise newException(ValueError, "DAC package manifest is invalid")
  appendU64Le(result, m.packageId)
  result.add(uint8(ord(m.transferClass)))
  appendU16Le(result, m.chunkBytes)
  appendU16Le(result, m.dataCount)
  appendU16Le(result, m.parityCount)
  appendU16Le(result, m.groupSize)
  result.add(uint8(ord(m.repairMode)))
  appendBytes(result, m.digest)
  appendU64Le(result, m.totalLen)
  result.add(m.nameLen)

proc decodeDacPackageManifest*(A: openArray[uint8]): DacPackageManifest {.role: parser.} =
  ## A: package manifest body bytes.
  var
    digest: array[32, uint8] = default(array[32, uint8])
    i: int = 0
  if A.len != dacPackageManifestLen:
    raise newException(ValueError, "DAC package manifest body length mismatch")
  while i < digest.len:
    digest[i] = A[18 + i]
    i = i + 1
  result.packageId = readU64Le(A, 0)
  result.transferClass = dacFromId[DacTransferClass](A[8])
  result.chunkBytes = readU16Le(A, 9)
  result.dataCount = readU16Le(A, 11)
  result.parityCount = readU16Le(A, 13)
  result.groupSize = readU16Le(A, 15)
  result.repairMode = dacFromId[DacRepairMode](A[17])
  result.digest = digest
  result.totalLen = readU64Le(A, 50)
  result.nameLen = A[58]
  if not validateDacPackageManifest(result):
    raise newException(ValueError, "DAC package manifest is invalid")
