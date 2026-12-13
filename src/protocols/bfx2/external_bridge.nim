## -----------------------------------------------------------
## BFX2 External Bridge <- official extension envelope contract
## -----------------------------------------------------------

import ../types
import ./types
import ./schema_ids
import ./writer
import ./reader
import runePragmas
import protocols/containers/answer

proc validateExternalEnvelope*(schemaId: uint16): tuple[ok: bool, err: string] {.role: parser.} =
  ## Validate that schema id is in reserved external range.
  if not isExternalSchemaId(schemaId):
    return (false, "bfx2: schema id is outside external reserved range")
  result = (true, "")

proc encodeExternalEnvelope*(
    schemaId: uint16;
    schemaVersion: uint16;
    payload: ByteSeq;
    flags: uint16 = bfxFlagChecksum
): Answer[ByteSeq] {.role: helper.} =
  ## Encode external envelope into BFX2 wire packet.
  var
    v: tuple[ok: bool, err: string] = validateExternalEnvelope(schemaId)
  if not v.ok:
    return refuse[seq[byte]](v.err)
  result = answer(encodeBfxEnvelope(schemaId, schemaVersion, payload, flags))

proc decodeExternalEnvelope*(bs: ByteSeq): ExternalDecodeResult {.role: parser.} =
  ## Decode BFX2 wire packet and validate external schema range.
  var
    d: Answer[BfxEnvelope] = default(Answer[BfxEnvelope])
    v: tuple[ok: bool, err: string] = default(tuple[ok: bool, err: string])
  d = decodeBfxEnvelope(bs)
  if not d.ok:
    return Answer[ExternalEnvelope](ok: false, value: (0'u16, 0'u16, 0'u16, @[]), err: d.err)
  v = validateExternalEnvelope(d.value.header.schemaId)
  if not v.ok:
    return Answer[ExternalEnvelope](ok: false, value: (0'u16, 0'u16, 0'u16, @[]), err: v.err)
  result.ok = true
  result.value.schemaId = d.value.header.schemaId
  result.value.schemaVersion = d.value.header.schemaVersion
  result.value.flags = d.value.header.flags
  result.value.payload = d.value.payload
  result.err = ""

