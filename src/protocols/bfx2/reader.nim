## ======================================================================
## | BFX2 Reader <- bytes a stranger wrote, back into JSON values         |
## |--------------------------------------------------------------------|
## | envelope   magic 4 | format 2 | schema 2 | schema version 2 |        |
## |            flags 2 | payload length 4 | checksum 4 | payload         |
## | packet     wire type 1 | length 4 | that many bytes                  |
## | object     count 2, then per field:                                  |
## |            id 2 | wire type 1 | zero 1 | length 4 |                  |
## |            name length 2 | name | value                              |
## | sequence   count 4, then per item: length 4 | packet                 |
## | option     0x00, or 0x01 | length 4 | packet                         |
## |                                                                      |
## | Every number is little-endian. Every length is compared with the     |
## | bytes that are there before it is used, and nothing may be left over.|
## ======================================================================

import std/json

import ../types
import ../byte_codec
import ./types
import ./errors
import ./checksum
import runePragmas
import protocols/containers/answer

const
  packetHeadLen = 5
    ## wire type (1) | length (4)
  fieldHeadLen = 8
    ## id (2) | wire type (1) | zero (1) | length (4)

type
  BfxPacket {.role: preparedData.} = tuple
    ## One value as it stands on the wire: its type and its own bytes.
    wt: BfxWireType
    raw: ByteSeq

  BfxObjectField {.role: preparedData.} = tuple
    ## One field of an object, read up to its value. `next`: where the
    ## following field starts.
    id: uint16
    name: string
    packet: BfxPacket
    next: int

  BfxEnvelope* {.role: preparedData.} = tuple
    ## A checked envelope: its header and its payload, still encoded.
    header: BfxHeader
    payload: ByteSeq

proc bad(err: string): Answer[JsonNode] {.gcsafe, role: helper.} =
  ## err: why a value was refused. The value beside it is a JSON null, never nil.
  result = Answer[JsonNode](ok: false, value: newJNull(), err: err)

proc widthOf(wt: BfxWireType): int {.gcsafe, role: parser.} =
  ## wt: how many bytes a value of that type has, -1 when it varies.
  case wt
  of bfxWtU8, bfxWtI8, bfxWtBool: result = 1
  of bfxWtU16, bfxWtI16: result = 2
  of bfxWtU32, bfxWtI32, bfxWtF32: result = 4
  of bfxWtU64, bfxWtI64, bfxWtF64, bfxWtEnum: result = 8
  else: result = -1

proc lengthAt(A: ByteSeq, o: int): int {.gcsafe, role: sanitizer.} =
  ## A/o: the length written at `o` -> how long the part after it is, or -1 when
  ## that part does not lie inside `A`.
  var
    l: uint32 = 0'u32
  if o < 0 or o + 4 > A.len:
    return -1
  l = readU32Le(A, o)
  if uint64(l) > uint64(A.len - o - 4):
    return -1
  result = int(l)

proc intNode(v: int64): Answer[JsonNode] {.gcsafe, role: parser.} =
  ## v: a number -> its JSON value, refused when this machine's `int` is smaller.
  if v < int64(low(int)) or v > int64(high(int)):
    return bad(bfxErrIntegerOutOfRange)
  result = answer(newJInt(int(v)))

proc uintNode(v: uint64): Answer[JsonNode] {.gcsafe, role: parser.} =
  ## v: a number without a sign; JSON integers here have one.
  if v > uint64(high(int64)):
    return bad(bfxErrIntegerOutOfRange)
  result = intNode(int64(v))

proc parsePacket(bs: ByteSeq): Answer[BfxPacket] {.gcsafe, role: parser.} =
  ## bs: exactly one packet, no byte more.
  if bs.len < packetHeadLen:
    return refuse[BfxPacket](bfxErrTruncated)
  if bs[0] > uint8(ord(high(BfxWireType))):
    return refuse[BfxPacket](bfxErrInvalidWireType)
  if readU32Le(bs, 1) > uint32(bfxMaxValuePacketBytes):
    return refuse[BfxPacket](bfxErrResourceLimit)
  if lengthAt(bs, 1) != bs.len - packetHeadLen:
    return refuse[BfxPacket](bfxErrTruncated)
  result = answer((wt: BfxWireType(bs[0]), raw: bs[packetHeadLen .. ^1]))

proc valueOf(wt: BfxWireType, raw: ByteSeq, depth: int = 0): Answer[JsonNode] {.
    gcsafe, role: parser.}
  ## wt/raw/depth: one value's type and bytes, and how many values it lies in.

proc packetValue(bs: ByteSeq, depth: int): Answer[JsonNode] {.gcsafe, role: parser.} =
  ## bs/depth: one packet -> its value.
  var
    p: Answer[BfxPacket] = parsePacket(bs)
  if not p.ok:
    return bad(p.err)
  result = valueOf(p.value.wt, p.value.raw, depth)

proc fieldAt(raw: ByteSeq, o: int): Answer[BfxObjectField] {.gcsafe,
    role: parser.} =
  ## raw/o: an object's bytes and where a field starts. The name must hash to
  ## the id in front of it.
  var
    f: BfxObjectField = default(BfxObjectField)
    l: int = 0
    at: int = o + fieldHeadLen
    nameLen: int = 0
  if at > raw.len or raw[o + 3] != 0'u8:
    return refuse[BfxObjectField](bfxErrInvalidObjectField)
  if raw[o + 2] > uint8(ord(high(BfxWireType))):
    return refuse[BfxObjectField](bfxErrInvalidWireType)
  l = lengthAt(raw, o + 4)
  if l < 2:
    return refuse[BfxObjectField](bfxErrInvalidObjectField)
  f.id = readU16Le(raw, o)
  nameLen = int(readU16Le(raw, at))
  if 2 + nameLen > l:
    return refuse[BfxObjectField](bfxErrInvalidObjectField)
  f.next = at + l
  f.name = readText(raw, at + 2, nameLen)
  f.packet = (wt: BfxWireType(raw[o + 2]), raw: raw[at + 2 + nameLen ..< f.next])
  if hashFieldId(f.name) != f.id:
    return refuse[BfxObjectField](bfxErrInvalidObjectField)
  result = answer(f)

proc parseObject(raw: ByteSeq, depth: int): Answer[JsonNode] {.gcsafe, role: parser.} =
  ## raw/depth: an object. Its fields are sorted by id, and by name among equal
  ## ids, each exactly once, so one object has one spelling.
  var
    f: Answer[BfxObjectField] = default(Answer[BfxObjectField])
    last: tuple[id: uint16, name: string] = (0'u16, "")
    child: Answer[JsonNode] = default(Answer[JsonNode])
    node: JsonNode = newJObject()
    o: int = 2
  if raw.len < 2:
    return bad(bfxErrInvalidObjectField)
  if int(readU16Le(raw, 0)) > bfxMaxCollectionEntries:
    return bad(bfxErrResourceLimit)
  for i in 0 ..< int(readU16Le(raw, 0)):
    f = fieldAt(raw, o)
    if not f.ok:
      return bad(f.err)
    if i > 0 and (f.value.id, f.value.name) <= last:
      return bad(bfxErrInvalidObjectField)
    last = (f.value.id, f.value.name)
    child = valueOf(f.value.packet.wt, f.value.packet.raw, depth + 1)
    if not child.ok:
      return child
    node[f.value.name] = child.value
    o = f.value.next
  if o != raw.len:
    return bad(bfxErrInvalidObjectField)
  result = answer(node)

proc parseSeq(raw: ByteSeq, depth: int): Answer[JsonNode] {.gcsafe, role: parser.} =
  ## raw/depth: a sequence. Each item has a length and a packet.
  var
    child: Answer[JsonNode] = default(Answer[JsonNode])
    node: JsonNode = newJArray()
    l: int = 0
    o: int = 4
  if raw.len < 4:
    return bad(bfxErrInvalidSequenceField)
  if readU32Le(raw, 0) > uint32(bfxMaxCollectionEntries):
    return bad(bfxErrResourceLimit)
  for i in 0 ..< int(readU32Le(raw, 0)):
    l = lengthAt(raw, o)
    if l < 0:
      return bad(bfxErrInvalidSequenceField)
    child = packetValue(raw[o + 4 ..< o + 4 + l], depth + 1)
    if not child.ok:
      return child
    node.add(child.value)
    o = o + 4 + l
  if o != raw.len:
    return bad(bfxErrInvalidSequenceField)
  result = answer(node)

proc parseOption(raw: ByteSeq, depth: int): Answer[JsonNode] {.gcsafe, role: parser.} =
  ## raw/depth: nothing (one zero byte), or a one and a value.
  if raw == @[0'u8]:
    return answer(newJNull())
  if raw.len < packetHeadLen or raw[0] != 1'u8 or
      lengthAt(raw, 1) != raw.len - packetHeadLen:
    return bad(bfxErrInvalidOptionField)
  result = packetValue(raw[packetHeadLen .. ^1], depth + 1)

proc valueOf(wt: BfxWireType, raw: ByteSeq, depth: int = 0): Answer[JsonNode] =
  if depth > bfxMaxNestingDepth:
    return bad(bfxErrResourceLimit)
  if widthOf(wt) >= 0 and raw.len != widthOf(wt):
    return bad(bfxErrTruncated)
  case wt
  of bfxWtBool:
    if raw[0] > 1'u8:
      return bad(bfxErrInvalidBoolField)
    result = answer(newJBool(raw[0] == 1'u8))
  of bfxWtU8: result = uintNode(uint64(raw[0]))
  of bfxWtU16: result = uintNode(uint64(readU16Le(raw, 0)))
  of bfxWtU32: result = uintNode(uint64(readU32Le(raw, 0)))
  of bfxWtU64, bfxWtEnum: result = uintNode(readU64Le(raw, 0))
  of bfxWtI8: result = intNode(int64(cast[int8](raw[0])))
  of bfxWtI16: result = intNode(int64(cast[int16](readU16Le(raw, 0))))
  of bfxWtI32: result = intNode(int64(cast[int32](readU32Le(raw, 0))))
  of bfxWtI64: result = intNode(cast[int64](readU64Le(raw, 0)))
  of bfxWtF32: result = answer(newJFloat(float64(cast[float32](readU32Le(raw, 0)))))
  of bfxWtF64: result = answer(newJFloat(cast[float64](readU64Le(raw, 0))))
  of bfxWtBytes, bfxWtString: result = answer(newJString(bytesToString(raw)))
  of bfxWtObject: result = parseObject(raw, depth)
  of bfxWtSeq: result = parseSeq(raw, depth)
  of bfxWtOption: result = parseOption(raw, depth)
  of bfxWtUnknown: result = bad(bfxErrInvalidWireType)

proc decodeJsonNodePacket*(bs: ByteSeq): Answer[JsonNode] {.gcsafe, role: parser.} =
  ## bs: one packet as a JSON value, or why it is none.
  result = packetValue(bs, 0)

proc checksumFits(bs: ByteSeq, H: BfxHeader): bool {.gcsafe, role: parser.} =
  ## bs/H: the envelope and its header. Without the flag the field must be zero;
  ## with it, it covers the 16 bytes before it and the whole payload.
  if (H.flags and bfxFlagChecksum) == 0'u16:
    return H.headerChecksum == 0'u32
  result = H.headerChecksum == crc32(bs[0 ..< 16] & bs[bfxHeaderLen .. ^1])

proc decodeBfxEnvelope*(bs: ByteSeq): Answer[BfxEnvelope] {.gcsafe, role: parser.} =
  ## bs: a whole envelope -> its header and payload, or why it is refused.
  var
    H: BfxHeader = default(BfxHeader)
  if bs.len == 0:
    return refuse[BfxEnvelope](bfxErrEmptyInput)
  if bs.len < bfxHeaderLen:
    return refuse[BfxEnvelope](bfxErrHeaderTooShort)
  if bs[0 ..< bfxMagic.len] != @bfxMagic:
    return refuse[BfxEnvelope](bfxErrBadMagic)
  H = BfxHeader(magic: bfxMagic, formatVersion: readU16Le(bs, 4),
    schemaId: readU16Le(bs, 6), schemaVersion: readU16Le(bs, 8),
    flags: readU16Le(bs, 10), payloadLen: readU32Le(bs, 12),
    headerChecksum: readU32Le(bs, 16))
  if H.formatVersion != bfxFormatVersion:
    return refuse[BfxEnvelope](bfxErrUnsupportedFormatVersion)
  if H.payloadLen > uint32(bfxMaxEnvelopePayloadBytes):
    return refuse[BfxEnvelope](bfxErrResourceLimit)
  if int(H.payloadLen) != bs.len - bfxHeaderLen:
    return refuse[BfxEnvelope](bfxErrPayloadLengthMismatch)
  if not checksumFits(bs, H):
    return refuse[BfxEnvelope](bfxErrChecksumMismatch)
  result = answer((header: H, payload: bs[bfxHeaderLen .. ^1]))
