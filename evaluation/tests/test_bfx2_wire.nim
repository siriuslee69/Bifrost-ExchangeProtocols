## -----------------------------------------------------
## BFX2 Wire Tests <- envelope and dynamic value codecs
## -----------------------------------------------------

import std/[json, os, strutils, unittest]

import bifrost_exchange_protocols
import runePragmas
import ../../src/protocols/byte_codec

proc rewritePacketPayloadLen(P: var ByteSeq) {.role: helper.} =
  ## P: a packet whose bytes were changed; its length field is made to fit again.
  for i in 0 ..< 4:
    P[1 + i] = uint8((uint32(P.len - 5) shr (8 * i)) and 0xff'u32)

proc fieldEnd(P: ByteSeq, o: int): int {.role: parser.} =
  ## P/o: an object packet and where one field starts. Where it ends.
  result = o + 8 + int(readU32Le(P, o + 4))

proc swapFirstTwoObjectFields(P: var ByteSeq) {.role: helper.} =
  ## P: an object packet this test wrote, with two fields or more. The first two
  ## change places: type 1 | length 4 | count 2 | field | field | ...
  var
    a: int = 7
    b: int = fieldEnd(P, a)
    c: int = fieldEnd(P, b)
  P = P[0 ..< a] & P[b ..< c] & P[a ..< b] & P[c .. ^1]

suite "BFX2 Wire":
  # {.testKind: tkIntegration.}
  test "json node packet roundtrip":
    var
      n0: JsonNode = default(JsonNode)
      d: Answer[JsonNode] = default(Answer[JsonNode])
    n0 = %*{
      "name": "alpha",
      "enabled": true,
      "count": 42,
      "tags": ["a", "b", "c"],
      "meta": {"version": 1}
    }
    d = decodeJsonNodePacket(encodeJsonNodePacket(n0))
    check d.ok
    check d.value["name"].getStr() == "alpha"
    check d.value["enabled"].getBool()
    check d.value["count"].getInt() == 42
    check d.value["tags"].len == 3
    check d.value["meta"]["version"].getInt() == 1

  # {.testKind: tkIntegration.}
  test "option null roundtrip":
    var
      d: Answer[JsonNode] = default(Answer[JsonNode])
    d = decodeJsonNodePacket(encodeJsonNodePacket(newJNull()))
    check d.ok
    check d.value.kind == JNull

  # {.testKind: tkEdgeCase.}
  test "json node packet rejects non-canonical bool payload bytes":
    var
      packet: ByteSeq = default(ByteSeq)
      d: Answer[JsonNode] = default(Answer[JsonNode])
    packet = encodeValuePacket(bfxWtBool, @[2'u8])
    d = decodeJsonNodePacket(packet)
    check not d.ok
    check d.err == bfxErrInvalidBoolField

  # {.testKind: tkEdgeCase.}
  test "json node packet rejects non-canonical option presence bytes":
    var
      child: ByteSeq = default(ByteSeq)
      raw: ByteSeq = @[2'u8]
      packet: ByteSeq = default(ByteSeq)
      d: Answer[JsonNode] = default(Answer[JsonNode])
    child = encodeJsonNodePacket(newJString("value"))
    appendU32Le(raw, uint32(child.len))
    raw.add(child)
    packet = encodeValuePacket(bfxWtOption, raw)
    d = decodeJsonNodePacket(packet)
    check not d.ok
    check d.err == bfxErrInvalidOptionField

  # {.testKind: tkEdgeCase.}
  test "json node packet rejects u64 values that exceed host JSON int range":
    var
      raw: ByteSeq = @[]
      packet: ByteSeq = default(ByteSeq)
      d: Answer[JsonNode] = default(Answer[JsonNode])
    appendU64Le(raw, high(uint64))
    packet = encodeValuePacket(bfxWtU64, raw)
    d = decodeJsonNodePacket(packet)
    check not d.ok
    check d.err == bfxErrIntegerOutOfRange

  # {.testKind: tkEdgeCase.}
  test "json node packet rejects oversized u16 scalar payloads":
    var
      raw: ByteSeq = @[]
      packet: ByteSeq = default(ByteSeq)
      d: Answer[JsonNode] = default(Answer[JsonNode])
    appendU16Le(raw, 7'u16)
    raw.add(0'u8)
    packet = encodeValuePacket(bfxWtU16, raw)
    d = decodeJsonNodePacket(packet)
    check not d.ok
    check d.err == bfxErrTruncated

  # {.testKind: tkEdgeCase.}
  test "json node packet rejects oversized f64 scalar payloads":
    var
      raw: ByteSeq = @[]
      packet: ByteSeq = default(ByteSeq)
      d: Answer[JsonNode] = default(Answer[JsonNode])
    appendU64Le(raw, 0x3ff0000000000000'u64)
    raw.add(0'u8)
    packet = encodeValuePacket(bfxWtF64, raw)
    d = decodeJsonNodePacket(packet)
    check not d.ok
    check d.err == bfxErrTruncated

  # {.testKind: tkEdgeCase.}
  test "json node packet rejects trailing bytes inside object payload":
    var
      n0: JsonNode = default(JsonNode)
      packet: ByteSeq = default(ByteSeq)
      d: Answer[JsonNode] = default(Answer[JsonNode])
    n0 = %*{"name": "alpha"}
    packet = encodeJsonNodePacket(n0)
    packet.add(0'u8)
    rewritePacketPayloadLen(packet)
    d = decodeJsonNodePacket(packet)
    check not d.ok
    check d.err == bfxErrInvalidObjectField

  # {.testKind: tkEdgeCase.}
  test "json node packet rejects trailing bytes inside sequence payload":
    var
      n0: JsonNode = default(JsonNode)
      packet: ByteSeq = default(ByteSeq)
      d: Answer[JsonNode] = default(Answer[JsonNode])
    n0 = %*["a", "b"]
    packet = encodeJsonNodePacket(n0)
    packet.add(0'u8)
    rewritePacketPayloadLen(packet)
    d = decodeJsonNodePacket(packet)
    check not d.ok
    check d.err == bfxErrInvalidSequenceField

  # {.testKind: tkEdgeCase.}
  test "json node packet rejects mismatched object field ids":
    var
      n0: JsonNode = default(JsonNode)
      packet: ByteSeq = default(ByteSeq)
      d: Answer[JsonNode] = default(Answer[JsonNode])
    n0 = %*{"name": "alpha"}
    packet = encodeJsonNodePacket(n0)
    packet[7] = packet[7] xor 0x01'u8
    d = decodeJsonNodePacket(packet)
    check not d.ok
    check d.err == bfxErrInvalidObjectField

  # {.testKind: tkEdgeCase.}
  test "json node packet rejects non-canonical object field order":
    var
      n0: JsonNode = default(JsonNode)
      packet: ByteSeq = default(ByteSeq)
      d: Answer[JsonNode] = default(Answer[JsonNode])
    n0 = %*{"alpha": 1, "omega": 2}
    packet = encodeJsonNodePacket(n0)
    swapFirstTwoObjectFields(packet)
    d = decodeJsonNodePacket(packet)
    check not d.ok
    check d.err == bfxErrInvalidObjectField

  # {.testKind: tkEdgeCase.}
  test "json node packet rejects trailing bytes after null option payload":
    var
      packet: ByteSeq = default(ByteSeq)
      d: Answer[JsonNode] = default(Answer[JsonNode])
    packet = encodeJsonNodePacket(newJNull())
    packet.add(0'u8)
    rewritePacketPayloadLen(packet)
    d = decodeJsonNodePacket(packet)
    check not d.ok
    check d.err == bfxErrInvalidOptionField

  # {.testKind: tkEdgeCase.}
  test "json node packet rejects object keys that exceed u16 wire length":
    var
      n0: JsonNode = default(JsonNode)
      longKey: string = ""
    longKey = repeat('k', int(high(uint16)) + 1)
    n0 = newJObject()
    n0[longKey] = newJString("x")
    expect ValueError:
      discard encodeJsonNodePacket(n0)

  # {.testKind: tkEdgeCase.}
  test "json node packet rejects object field counts that exceed u16 wire length":
    var
      n0: JsonNode = default(JsonNode)
      i: int = 0
    n0 = newJObject()
    while i <= int(high(uint16)):
      n0[$i] = newJInt(i)
      i = i + 1
    expect ValueError:
      discard encodeJsonNodePacket(n0)

  # {.testKind: tkIntegration.}
  test "envelope roundtrip":
    var
      payload: ByteSeq = @[1'u8, 2'u8, 3'u8, 4'u8]
      d: Answer[BfxEnvelope] = default(Answer[BfxEnvelope])
      bs: ByteSeq = default(ByteSeq)
    bs = encodeBfxEnvelope(410'u16, 1'u16, payload, bfxFlagChecksum)
    d = decodeBfxEnvelope(bs)
    check d.ok
    check d.value.header.schemaId == 410'u16
    check d.value.payload == payload

  # {.testKind: tkEdgeCase.}
  test "checksum envelope accepts an empty payload":
    var
      d: Answer[BfxEnvelope] = default(Answer[BfxEnvelope])
    d = decodeBfxEnvelope(encodeBfxEnvelope(414'u16, 1'u16, @[],
      bfxFlagChecksum))
    check d.ok
    check d.value.payload.len == 0

  # {.testKind: tkUnit.}
  test "generic vector is stable":
    var
      hexPath = joinPath(getCurrentDir(), "evaluation", "tests", "vectors", "bfx2", "hello_payload_v2.hex")
      jsonPath = joinPath(getCurrentDir(), "evaluation", "tests", "vectors", "bfx2", "hello_payload_v2.json")
      packetHex = readFile(hexPath).strip().toUpperAscii()
      meta = parseJson(readFile(jsonPath))
      payload = encodeJsonNodePacket(meta["payload"])
    var packet = encodeBfxEnvelope(
      uint16(meta["schemaId"].getInt()),
      uint16(meta["schemaVersion"].getInt()),
      payload,
      uint16(meta["flags"].getInt())
    )
    check hexOf(packet) == packetHex.strip().toLowerAscii()
    var dec = decodeBfxEnvelope(unhex(packetHex))
    check dec.ok
    check dec.value.header.schemaId == uint16(meta["schemaId"].getInt())
    check dec.value.payload == payload

  # {.testKind: tkEdgeCase.}
  test "envelope checksum rejects checksum and payload changes":
    var
      payload: ByteSeq = @[7'u8, 8'u8, 9'u8]
      bs: ByteSeq = default(ByteSeq)
      d: Answer[BfxEnvelope] = default(Answer[BfxEnvelope])
    bs = encodeBfxEnvelope(411'u16, 1'u16, payload, bfxFlagChecksum)
    bs[16] = bs[16] xor 0x01'u8
    d = decodeBfxEnvelope(bs)
    check not d.ok
    check d.err == bfxErrChecksumMismatch
    bs = encodeBfxEnvelope(411'u16, 1'u16, payload, bfxFlagChecksum)
    bs[^1] = bs[^1] xor 0x01'u8
    d = decodeBfxEnvelope(bs)
    check not d.ok
    check d.err == bfxErrChecksumMismatch

  # {.testKind: tkUnit.}
  test "checksum mode and old version handling are explicit":
    var
      payload: ByteSeq = @[7'u8, 8'u8, 9'u8]
      bs: ByteSeq = default(ByteSeq)
      d: Answer[BfxEnvelope] = default(Answer[BfxEnvelope])
    bs = encodeBfxEnvelope(412'u16, 1'u16, payload)
    check bs[16] == 0'u8
    check bs[17] == 0'u8
    check bs[18] == 0'u8
    check bs[19] == 0'u8
    d = decodeBfxEnvelope(bs)
    check d.ok
    bs[4] = 1'u8
    bs[5] = 0'u8
    d = decodeBfxEnvelope(bs)
    check not d.ok
    check d.err == bfxErrUnsupportedFormatVersion

  # {.testKind: tkEdgeCase.}
  test "decoder rejects hostile dimensions and nesting":
    var
      raw: ByteSeq = @[]
      packet: ByteSeq = default(ByteSeq)
      nested: JsonNode = newJNull()
      parent: JsonNode = default(JsonNode)
      d: Answer[JsonNode] = default(Answer[JsonNode])
      i: int = 0
    appendU32Le(raw, uint32(bfxMaxCollectionEntries) + 1'u32)
    packet = encodeValuePacket(bfxWtSeq, raw)
    d = decodeJsonNodePacket(packet)
    check not d.ok
    check d.err == bfxErrResourceLimit
    while i <= bfxMaxNestingDepth:
      parent = newJArray()
      parent.add(nested)
      nested = parent
      i = i + 1
    d = decodeJsonNodePacket(encodeJsonNodePacket(nested))
    check not d.ok
    check d.err == bfxErrResourceLimit

  # {.testKind: tkEdgeCase.}
  test "truncated payload fails":
    var
      payload: ByteSeq = @[11'u8, 12'u8, 13'u8]
      bs: ByteSeq = default(ByteSeq)
      d: Answer[BfxEnvelope] = default(Answer[BfxEnvelope])
    bs = encodeBfxEnvelope(412'u16, 1'u16, payload)
    bs.setLen(bs.len - 1)
    d = decodeBfxEnvelope(bs)
    check not d.ok
    check d.err == bfxErrPayloadLengthMismatch
