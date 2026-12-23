## -------------------------------------------------------------------------
## Dump Records <- one waiting message as bytes, and "how far am I" as bytes
## -------------------------------------------------------------------------
##
## The caller may keep records in this form, or send them to another machine.
## Every number is little-endian.
##
## ╭─ ❧ Def. 1: one record 🌊
##
##   +-----+--------------+--------+-------+--------------+-------------+
##   | ver | u16 + stream | number | atMs  | u16 + sender | u32 + body  |
##   | u8  |              | u64    | u64   |              |             |
##   +-----+--------------+--------+-------+--------------+-------------+
##
## ╭─ ❧ Def. 2: cursors, "everything up to here is on my disk" 🍣
##
##   +-------+-------------------------------+
##   | count | count x (u16 + stream | u64)  |
##   | u16   |                               |
##   +-------+-------------------------------+
##
## Example 1. Stream "a", number 2, atMs 3, sender "s", body FF:
##
##   01 | 01 00 61 | 02 00.. | 03 00.. | 01 00 73 | 01 00 00 00 FF

import ../../types
import ../../ame/level0/bytes
import ../types
import ../../byte_codec
import runePragmas

proc appendDumpName(A: var ByteSeq, s: string) {.role: dataWriter, inline.} =
  ## A/s: s with its u16 length in front.
  requireAmeU16Len(s.len, "dump name")
  appendU16Le(A, uint16(s.len))
  appendBytes(A, toOpenArrayByte(s, 0, s.len - 1))

proc takeDumpName(r: var WireReader, A: openArray[uint8]): string {.role: parser.} =
  ## r/A: a u16-sized name.
  result = bytesToString(r.takeSmall(A, uint32(dumpNameMax)))

proc encodeDumpRecord*(R: DumpRecord): ByteSeq {.role: dataWriter,
    tag: "dump|wire".} =
  ## R: Def. 1.
  result.add(dumpRecordVersion)
  appendDumpName(result, R.stream)
  appendU64Le(result, R.number)
  appendU64Le(result, R.atMs)
  appendDumpName(result, R.sender)
  requireAmeU32Len(R.body.len, "dump body")
  appendU32Le(result, uint32(R.body.len))
  appendBytes(result, R.body)

proc decodeDumpRecord*(A: openArray[uint8], o: var int): DumpRecord {.
    role: parser, tag: "dump|wire".} =
  ## A/o: one record at o; o moves past it. Raises on anything malformed.
  var
    r: WireReader = wireReader("dump record", o)
  if r.takeU8(A) != dumpRecordVersion:
    raise newException(ValueError, "dump record has an unknown version")
  result.stream = r.takeDumpName(A)
  result.number = r.takeU64(A)
  result.atMs = r.takeU64(A)
  result.sender = r.takeDumpName(A)
  result.body = r.takeLarge(A, high(uint32))
  o = r.pos

proc encodeDumpCursors*(C: openArray[tuple[stream: string,
    settled: uint64]]): ByteSeq {.role: dataWriter, tag: "dump|wire".} =
  ## C: Def. 2.
  requireAmeU16Len(C.len, "dump cursor count")
  appendU16Le(result, uint16(C.len))
  for x in C:
    appendDumpName(result, x.stream)
    appendU64Le(result, x.settled)

proc decodeDumpCursors*(A: openArray[uint8]): seq[tuple[stream: string,
    settled: uint64]] {.role: parser, tag: "dump|wire".} =
  ## A: Def. 2. Raises on anything malformed.
  var
    r: WireReader = wireReader("dump cursors")
    name: string = ""
  for i in 0 ..< int(r.takeU16(A)):
    name = r.takeDumpName(A)
    result.add((name, r.takeU64(A)))
  if not r.atEnd(A):
    raise newException(ValueError, "dump cursors have trailing bytes")
