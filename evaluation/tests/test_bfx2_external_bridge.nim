## ---------------------------------------------------------------
## BFX2 External Bridge Tests <- extension contract and id ranges
## ---------------------------------------------------------------

import std/[json, os, strutils, unittest]

import bifrost_exchange_protocols
import ../../src/protocols/byte_codec

suite "BFX2 External Bridge":
  # {.testKind: tkUnit.}
  test "external schema classification":
    check isExternalSchemaId(schemaErmineReservedStart)
    check isExternalSchemaId(schemaErmineReservedEnd)
    check isErmineSchemaId(schemaErmineReservedStart)
    check not isErmineSchemaId(schemaExternalReservedEnd)
    check not isExternalSchemaId(399'u16)

  # {.testKind: tkIntegration.}
  test "external envelope roundtrip":
    var
      p0: ByteSeq = @[1'u8, 2'u8, 3'u8, 4'u8]
      enc: Answer[ByteSeq] = default(Answer[ByteSeq])
      dec: ExternalDecodeResult = default(ExternalDecodeResult)
    enc = encodeExternalEnvelope(410'u16, 1'u16, p0, bfxFlagChecksum)
    check enc.ok
    dec = decodeExternalEnvelope(enc.value)
    check dec.ok
    check dec.value.schemaId == 410'u16
    check dec.value.schemaVersion == 1'u16
    check dec.value.payload == p0

  # {.testKind: tkEdgeCase.}
  test "reject non-external schema in bridge encode/decode":
    var
      p0: ByteSeq = @[9'u8, 8'u8]
      enc: Answer[ByteSeq] = default(Answer[ByteSeq])
      dec: ExternalDecodeResult = default(ExternalDecodeResult)
      rawCore: ByteSeq = default(ByteSeq)
    enc = encodeExternalEnvelope(399'u16, 1'u16, p0)
    check not enc.ok
    rawCore = encodeBfxEnvelope(399'u16, 1'u16, p0)
    dec = decodeExternalEnvelope(rawCore)
    check not dec.ok

  # {.testKind: tkUnit.}
  test "external bridge vector is stable":
    var
      hexPath: string = ""
      jsonPath: string = ""
      packetHex: string = ""
      meta: JsonNode = default(JsonNode)
      payload: ByteSeq = default(ByteSeq)
      enc: Answer[ByteSeq] = default(Answer[ByteSeq])
      dec: ExternalDecodeResult = default(ExternalDecodeResult)
    hexPath = joinPath(getCurrentDir(), "evaluation", "tests", "vectors", "bfx2_external", "ermine_schema_410_v2.hex")
    jsonPath = joinPath(getCurrentDir(), "evaluation", "tests", "vectors", "bfx2_external", "ermine_schema_410_v2.json")
    packetHex = readFile(hexPath).strip().toUpperAscii()
    meta = parseJson(readFile(jsonPath))
    payload = unhex(meta["payloadHex"].getStr())
    enc = encodeExternalEnvelope(
      uint16(meta["schemaId"].getInt()),
      uint16(meta["schemaVersion"].getInt()),
      payload,
      uint16(meta["flags"].getInt())
    )
    check enc.ok
    check hexOf(enc.value) == packetHex.strip().toLowerAscii()
    dec = decodeExternalEnvelope(unhex(packetHex))
    check dec.ok
    check dec.value.schemaId == uint16(meta["schemaId"].getInt())
