## --------------------------------------------------------------------
## DAC Body Codec <- shared little-endian helpers and enum decoders
## --------------------------------------------------------------------

import ../../types
import ../types
import runePragmas

proc appendDacZeroBytes*(dst: var ByteSeq, count: int) {.role: dataWriter.} =
  ## dst: destination byte sequence.
  ## count: number of zero bytes to append.
  var
    i: int = 0
  if count < 0:
    raise newException(ValueError, "DAC zero-pad count must not be negative")
  while i < count:
    dst.add(0'u8)
    i = i + 1

proc rangeIsZero*(A: openArray[uint8], offset, count: int): bool {.role: parser.} =
  ## A: source bytes.
  ## offset/count: span to test for all-zero bytes.
  var
    i: int = 0
  if offset < 0 or count < 0 or offset > A.len or count > A.len - offset:
    return false
  result = true
  while i < count:
    if A[offset + i] != 0'u8:
      return false
    i = i + 1

proc dacFromId*[T: enum](id: uint8): T {.role: parser,
    inline.} =
  ## id: the raw byte off the wire.
  ##
  ##   dacFromId[DacRepairMode](A[17])
  ##
  ## Every DAC enum below is uint8-backed and numbered from 0x00 upward with
  ## no gaps, so the byte IS the ordinal and no lookup table is needed:
  ##
  ##   byte 0x00  0x01  0x02  0x03  ...  high(T)   past high(T)
  ##        |     |     |     |          |         |
  ##        v     v     v     v          v         raise ValueError
  ##       name0 name1 name2 name3      nameN
  ##
  ## Adding a name to one of those enums extends the accepted range on its
  ## own. Giving one an explicit non-contiguous value would break that, which
  ## is why the enums state every value rather than leaving them implicit.
  if id > uint8(ord(high(T))):
    raise newException(ValueError, "DAC byte is no " & $T)
  result = T(id)
