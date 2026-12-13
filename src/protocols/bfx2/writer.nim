## -----------------------------------------------------
## BFX2 Writer <- little-endian writers and value encode
## -----------------------------------------------------

import std/[algorithm, json]

import ../types
import ../byte_codec
import ./types
import ./checksum
import runePragmas

proc checkedU16Len(n: int; label: string): uint16 {.gcsafe, role: helper.} =
  ## checkedU16Len: reject one length/count that does not fit into u16.
  if n < 0 or n > int(high(uint16)):
    raise newException(ValueError, label & " exceeds u16")
  result = uint16(n)

proc checkedU32Len(n: int; label: string): uint32 {.gcsafe, role: helper.} =
  ## checkedU32Len: reject one length/count that does not fit into u32.
  if n < 0:
    raise newException(ValueError, label & " is negative")
  if uint64(n) > uint64(high(uint32)):
    raise newException(ValueError, label & " exceeds u32")
  result = uint32(n)

proc encodeValuePacket*(wt: BfxWireType, raw: ByteSeq): ByteSeq {.gcsafe, role: helper.} =
  ## encodeValuePacket: encode value packet.
  var
    rs: ByteSeq = @[]
  rs.add(uint8(wt))
  appendU32Le(rs, checkedU32Len(raw.len, "BFX2 packet payload length"))
  rs.add(raw)
  result = rs

proc encodeNodeRaw(n: JsonNode): tuple[wt: BfxWireType, raw: ByteSeq] {.gcsafe, role: helper.}
  ## encodeNodeRaw: encode node raw.

proc compareFields(a, b: BfxField): int {.gcsafe, role: helper.} =
  ## compareFields: build compare fields.
  if a.fieldId < b.fieldId:
    return -1
  if a.fieldId > b.fieldId:
    return 1
  result = cmp(a.fieldName, b.fieldName)

proc encodeObject(n: JsonNode): ByteSeq {.gcsafe, role: helper.} =
  ## encodeObject: encode object.
  var
    fs: seq[BfxField] = @[]
    t: tuple[wt: BfxWireType, raw: ByteSeq] = default(tuple[wt: BfxWireType, raw: ByteSeq])
    keyBytes: ByteSeq = default(ByteSeq)
    valueBytes: ByteSeq = default(ByteSeq)
    i: int = 0
  for k, v in n:
    t = encodeNodeRaw(v)
    fs.add(BfxField(
      fieldId: hashFieldId(k),
      fieldName: k,
      wireType: t.wt,
      value: t.raw
    ))
  fs.sort(compareFields)
  appendU16Le(result, checkedU16Len(fs.len, "BFX2 object field count"))
  i = 0
  while i < fs.len:
    appendU16Le(result, fs[i].fieldId)
    result.add(uint8(fs[i].wireType))
    result.add(0'u8)
    keyBytes = stringToBytes(fs[i].fieldName)
    valueBytes = @[]
    appendU16Le(valueBytes, checkedU16Len(keyBytes.len, "BFX2 object key length"))
    valueBytes.add(keyBytes)
    valueBytes.add(fs[i].value)
    appendU32Le(result, checkedU32Len(valueBytes.len, "BFX2 object field payload length"))
    result.add(valueBytes)
    i.inc

proc encodeSeq(n: JsonNode): ByteSeq {.gcsafe, role: helper.} =
  ## encodeSeq: encode seq.
  var
    i: int = 0
    t: tuple[wt: BfxWireType, raw: ByteSeq] = default(tuple[wt: BfxWireType, raw: ByteSeq])
    packet: ByteSeq = @[]
  appendU32Le(result, checkedU32Len(n.len, "BFX2 sequence element count"))
  i = 0
  while i < n.len:
    t = encodeNodeRaw(n[i])
    packet = encodeValuePacket(t.wt, t.raw)
    appendU32Le(result, checkedU32Len(packet.len, "BFX2 sequence packet length"))
    result.add(packet)
    i.inc

proc encodeNodeRaw(n: JsonNode): tuple[wt: BfxWireType, raw: ByteSeq] {.gcsafe, role: helper.} =
  ## encodeNodeRaw: encode node raw.
  var
    f64u: uint64 = 0'u64
    iv: int64 = 0'i64
  case n.kind
  of JNull:
    result.wt = bfxWtOption
    result.raw = @[0'u8]
  of JBool:
    result.wt = bfxWtBool
    result.raw = @[if n.getBool(): 1'u8 else: 0'u8]
  of JInt:
    result.wt = bfxWtI64
    result.raw = @[]
    iv = int64(n.getInt())
    appendU64Le(result.raw, cast[uint64](iv))
  of JFloat:
    result.wt = bfxWtF64
    result.raw = @[]
    f64u = cast[uint64](n.getFloat())
    appendU64Le(result.raw, f64u)
  of JString:
    result.wt = bfxWtString
    result.raw = stringToBytes(n.getStr())
  of JObject:
    result.wt = bfxWtObject
    result.raw = encodeObject(n)
  of JArray:
    result.wt = bfxWtSeq
    result.raw = encodeSeq(n)

proc encodeJsonNodePacket*(n: JsonNode): ByteSeq {.gcsafe, role: helper.} =
  ## encodeJsonNodePacket: encode JSON node packet.
  var
    t: tuple[wt: BfxWireType, raw: ByteSeq] = default(tuple[wt: BfxWireType, raw: ByteSeq])
  t = encodeNodeRaw(n)
  result = encodeValuePacket(t.wt, t.raw)

proc encodeBfxEnvelope*(schemaId: uint16, schemaVersion: uint16,
    payload: ByteSeq, flags: uint16 = 0'u16): ByteSeq {.gcsafe, role: helper.} =
  ## encodeBfxEnvelope: encode a current BFX2 envelope. Checksum bytes are
  ## zero when the checksum flag is absent; v2 checks header prefix + payload.
  var
    hdr: ByteSeq = @[]
    resultBytes: ByteSeq = @[]
    cs: uint32 = 0
    i: int = 0
  if payload.len > bfxMaxEnvelopePayloadBytes:
    raise newException(ValueError, "BFX2 envelope payload exceeds its limit")
  i = 0
  while i < bfxMagic.len:
    hdr.add(bfxMagic[i])
    i.inc
  appendU16Le(hdr, bfxFormatVersion)
  appendU16Le(hdr, schemaId)
  appendU16Le(hdr, schemaVersion)
  appendU16Le(hdr, flags)
  appendU32Le(hdr, checkedU32Len(payload.len, "BFX2 envelope payload length"))
  resultBytes = hdr
  if (flags and bfxFlagChecksum) != 0'u16:
    resultBytes.add(payload)
    cs = crc32(resultBytes)
    resultBytes.setLen(16)
  appendU32Le(resultBytes, cs)
  resultBytes.add(payload)
  result = resultBytes
