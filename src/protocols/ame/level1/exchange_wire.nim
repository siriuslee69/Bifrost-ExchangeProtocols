## -------------------------------------------------------------------------
## AME Exchange Wire <- exchange requests, offers and replies as bytes
## -------------------------------------------------------------------------
##
## What the values mean is exchange_paths.nim; this file only writes them
## down and reads them back.
##
##   request  tier id (u32 LE) | 6 masks | n | id 1 .. id n | proof |
##            tag length | padding
##   offer    request id (u32 LE) | base epoch (u32 LE) | request |
##            count | public keys | count | signatures
##   reply    request id | base epoch | request |
##            count | envelopes (ciphertext, sender key) | count | signatures
##
## Keys, ciphertexts and the request inside an offer carry a u32 LE length in
## front. Every decoder refuses a length past the end and any byte left over.

import ../../types
import ../types
import ../level0/bytes
import ./padding
import ./algorithms
import ./exchange_paths
import ../../byte_codec
import runePragmas

const
  ameMaxExchangeComponentLen* = 16_777_216'u32
  ameExchangeRequestFixedLen* = 14
    ## tier (4 + 6) | id count (1) | proof | tag length | padding (3);
    ## the ids themselves follow the count.

proc algorithmIdValid*(id: uint8): bool {.role: parser.} =
  ## id: stable one-byte KEM registry value.
  result = id >= uint8(ord(low(AmeKemAlgorithm))) and
    id <= uint8(ord(high(AmeKemAlgorithm)))

proc algorithmFromId*(id: uint8): AmeKemAlgorithm {.role: parser.} =
  ## id: stable one-byte KEM registry value.
  if not algorithmIdValid(id):
    raise newException(ValueError, "AME KEM algorithm id is unknown")
  result = AmeKemAlgorithm(id)

proc ameAuthTagLenFromId*(id: uint8): AmeAuthTagLen {.role: parser.} =
  ## id: the one byte a peer used to name a tag length. Only the three
  ## defined sizes decode; anything else is refused rather than rounded.
  case id
  of 16'u8: result = aatl16
  of 24'u8: result = aatl24
  of 32'u8: result = aatl32
  else:
    raise newException(ValueError, "AME auth tag length is not 16, 24 or 32")

proc exchangeProofFromId(id: uint8): AmeExchangeProof {.role: parser.} =
  ## id: the proof byte of a request.
  case id
  of 0'u8: result = aepFrame
  of 1'u8: result = aepSignatures
  else:
    raise newException(ValueError, "AME exchange proof kind is not 0 or 1")

proc encodeAmeKemAlgorithms*(A: AmeKemAlgorithms): ByteSeq {.
    role: dataWriter.} =
  ## A: immutable KEM layout encoded as length and stable one-byte ids.
  var i: int = 0
  if A.length == 0 or A.length > ameMaxAlgorithmSlots:
    raise newException(ValueError, "AME KEM layout length is invalid")
  result.add(A.length)
  while i < int(A.length):
    result.add(uint8(ord(A.algorithms[i])))
    i = i + 1

proc appendExchangeTier(A: var ByteSeq, t: AmeMaskTier) {.
    role: dataWriter.} =
  ## A/t: destination and compact stable target-tier fields.
  requireExchangeTierShape(t)
  appendU32Le(A, t.tierId)
  A.add(t.masks[afKem])
  A.add(t.masks[afCipher])
  A.add(t.masks[afMac])
  A.add(t.masks[afHash])
  A.add(t.masks[afSignature])
  A.add(t.masks[afKdf])

proc encodeAmeExchangeRequest*(r: AmeExchangeRequest): ByteSeq {.
    role: dataWriter.} =
  ## r: request -> the bytes in the box above.
  if (r.exchangeMask and not r.targetTier.masks[afKem]) != 0'u8 or
      r.exchangeIds.len != selectedAlgorithmCount(r):
    raise newException(ValueError, "AME exchange request mask is invalid")
  appendExchangeTier(result, r.targetTier)
  result.add(uint8(r.exchangeIds.len))
  for a in r.exchangeIds:
    result.add(uint8(ord(a)))
  result.add(uint8(ord(r.proof)))
  result.add(uint8(ord(r.params.authTagLen)))
  result.add(uint8(ord(r.params.padding)))

proc encodeAmeExchangeOfferCore(o: AmeExchangeOffer): ByteSeq {.
    role: truthBuilder.} =
  ## o: canonical wire transaction and KEM public keys without proof fields.
  appendU32Le(result, o.requestId)
  appendU32Le(result, o.baseEpochId)
  appendLarge(result, encodeAmeExchangeRequest(o.request))
  if o.publicKeys.len != selectedAlgorithmCount(o.request):
    raise newException(ValueError, "AME exchange offer public-key count mismatch")
  appendU32Le(result, uint32(o.publicKeys.len))
  for key in o.publicKeys:
    appendLarge(result, key)

proc encodeAmeExchangeOffer*(o: AmeExchangeOffer): ByteSeq {.
    role: dataWriter.} =
  ## o: canonical offer bytes authenticated by handshake or current epoch.
  result = encodeAmeExchangeOfferCore(o)
  appendU32Le(result, uint32(o.signatures.len))
  for signature in o.signatures:
    appendLarge(result, signature)

proc encodeAmeExchangeOfferSubject*(o: AmeExchangeOffer): ByteSeq {.
    role: truthBuilder.} =
  ## o: domain-separated KEM public-key offer excluding its signatures.
  appendAmeLabel(result, "AME-KEM-OFFER-v1")
  appendBytes(result, encodeAmeExchangeOfferCore(o))

proc encodeAmeExchangeReply*(r: AmeExchangeReply): ByteSeq {.
    role: dataWriter.} =
  ## r: canonical exchange reply bytes carrying the exact target tier again.
  appendU32Le(result, r.requestId)
  appendU32Le(result, r.baseEpochId)
  appendLarge(result, encodeAmeExchangeRequest(r.request))
  if r.requestId == 0'u32 or
      r.envelopes.len != selectedAlgorithmCount(r.request):
    raise newException(ValueError, "AME exchange reply is invalid")
  appendU32Le(result, uint32(r.envelopes.len))
  for envelope in r.envelopes:
    appendLarge(result, envelope.ciphertext)
    appendLarge(result, envelope.senderPublicKey)
  appendU32Le(result, uint32(r.signatures.len))
  for signature in r.signatures:
    appendLarge(result, signature)

proc encodeAmeExchangeReplySubject*(o: AmeExchangeOffer,
    r: AmeExchangeReply): ByteSeq {.role: truthBuilder.} =
  ## o/r: complete KEM offer and matching encapsulation reply without signatures.
  if r.requestId != o.requestId or r.baseEpochId != o.baseEpochId or
      r.request.exchangeMask != o.request.exchangeMask or
      r.request.targetTier != o.request.targetTier:
    raise newException(ValueError, "AME exchange reply transaction mismatch")
  appendAmeLabel(result, "AME-KEM-REPLY-v1")
  appendLarge(result, encodeAmeExchangeOfferSubject(o))
  appendU32Le(result, r.requestId)
  appendU32Le(result, r.baseEpochId)
  appendLarge(result, encodeAmeExchangeRequest(r.request))
  if r.envelopes.len != selectedAlgorithmCount(r.request):
    raise newException(ValueError, "AME exchange reply envelope count mismatch")
  appendU32Le(result, uint32(r.envelopes.len))
  for envelope in r.envelopes:
    appendLarge(result, envelope.ciphertext)
    appendLarge(result, envelope.senderPublicKey)

proc decodeAmeKemAlgorithms*(A: openArray[uint8]): AmeKemAlgorithms {.
    role: parser.} =
  ## A: immutable KEM layout bytes containing length and stable ids.
  ## A peer naming a family this build left out is refused here, before any
  ## key material is generated or read.
  var
    n: int = 0
    i: int = 0
  if A.len == 0:
    raise newException(ValueError, "AME KEM layout is empty")
  n = int(A[0])
  if n == 0 or n > ameMaxAlgorithmSlots or A.len != n + 1:
    raise newException(ValueError, "AME KEM layout length mismatch")
  result.length = uint8(n)
  while i < n:
    result.algorithms[i] = algorithmFromId(A[i + 1])
    if i > 0:
      requireWireOrder(A[i], A[i + 1], "KEM")
    requireAmeKemBuilt(result.algorithms[i])
    i = i + 1

proc decodeAmeExchangeRequest*(A: AmeKemAlgorithms, current: uint8,
    B: openArray[uint8]): AmeExchangeRequest {.role: parser.} =
  ## A/current/B: layout, the KEM mask switched on right now (0 in a
  ## handshake), and request bytes.
  var
    t: AmeMaskTier = default(AmeMaskTier)
    n: int = 0
    ids: seq[AmeKemAlgorithm] = @[]
    o: int = 0
  if B.len < ameExchangeRequestFixedLen:
    raise newException(ValueError, "AME exchange request is truncated")
  n = int(B[10])
  if n > ameMaxAlgorithmSlots or B.len != ameExchangeRequestFixedLen + n:
    raise newException(ValueError, "AME exchange request length mismatch")
  t.tierId = uint32(B[0]) or (uint32(B[1]) shl 8) or
    (uint32(B[2]) shl 16) or (uint32(B[3]) shl 24)
  t.masks[afKem] = B[4]
  t.masks[afCipher] = B[5]
  t.masks[afMac] = B[6]
  t.masks[afHash] = B[7]
  t.masks[afSignature] = B[8]
  t.masks[afKdf] = B[9]
  while ids.len < n:
    ids.add(algorithmFromId(B[11 + ids.len]))
  o = 11 + n
  result = initAmeExchangeRequest(A, t,
    exchangeMaskFromIds(A, t.masks[afKem], current, ids),
    AmeRuntimeParams(authTagLen: ameAuthTagLenFromId(B[o + 1]),
    padding: amePaddingPolicyFromId(B[o + 2])),
    exchangeProofFromId(B[o]))

proc decodeAmeExchangeOffer*(A: AmeKemAlgorithms, current: uint8,
    B: openArray[uint8]): AmeExchangeOffer {.role: parser.} =
  ## A/current/B: layout, KEM mask switched on now (0 in a handshake), bytes.
  var
    r: WireReader = wireReader("AME exchange")
    count: int = 0
    requestBytes: ByteSeq = @[]
    signatures: seq[ByteSeq] = @[]
  result.requestId = r.takeU32(B)
  result.baseEpochId = r.takeU32(B)
  requestBytes = r.takeLarge(B, ameMaxExchangeComponentLen)
  result.request = decodeAmeExchangeRequest(A, current, requestBytes)
  count = checkedAmeWireLen(r.takeU32(B), uint32(ameMaxAlgorithmSlots),
    "exchange public-key count")
  if count != selectedAlgorithmCount(result.request):
    raise newException(ValueError, "AME exchange offer public-key count mismatch")
  while result.publicKeys.len < count:
    result.publicKeys.add(r.takeLarge(B, ameMaxExchangeComponentLen))
  count = checkedAmeWireLen(r.takeU32(B), uint32(ameMaxAlgorithmSlots),
    "exchange signature count")
  while result.signatures.len < count:
    result.signatures.add(r.takeLarge(B, ameMaxExchangeComponentLen))
  if not r.atEnd(B):
    raise newException(ValueError, "AME exchange offer has trailing bytes")
  signatures = result.signatures
  result = initAmeExchangeOffer(result.requestId, result.baseEpochId,
    result.request, result.publicKeys)
  result.signatures = signatures

proc decodeAmeExchangeReply*(A: AmeKemAlgorithms, current: uint8,
    B: openArray[uint8]): AmeExchangeReply {.role: parser.} =
  ## A/current/B: layout, KEM mask switched on now (0 in a handshake), bytes.
  var
    r: WireReader = wireReader("AME exchange")
    count: int = 0
    requestBytes: ByteSeq = @[]
    envelope: AmeKemEnvelope = default(AmeKemEnvelope)
  result.requestId = r.takeU32(B)
  result.baseEpochId = r.takeU32(B)
  requestBytes = r.takeLarge(B, ameMaxExchangeComponentLen)
  result.request = decodeAmeExchangeRequest(A, current, requestBytes)
  count = checkedAmeWireLen(r.takeU32(B), uint32(ameMaxAlgorithmSlots),
    "exchange envelope count")
  if count != selectedAlgorithmCount(result.request):
    raise newException(ValueError, "AME exchange reply envelope count mismatch")
  while result.envelopes.len < count:
    envelope.ciphertext = r.takeLarge(B, ameMaxExchangeComponentLen)
    envelope.senderPublicKey = r.takeLarge(B, ameMaxExchangeComponentLen)
    result.envelopes.add(envelope)
  count = checkedAmeWireLen(r.takeU32(B), uint32(ameMaxAlgorithmSlots),
    "exchange reply signature count")
  while result.signatures.len < count:
    result.signatures.add(r.takeLarge(B, ameMaxExchangeComponentLen))
  if not r.atEnd(B) or result.requestId == 0'u32:
    raise newException(ValueError, "AME exchange reply is invalid")
