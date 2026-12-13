## -------------------------------------------------------------------------
## AME Exchange Paths <- immutable KEM slots and target-tier transactions
## -------------------------------------------------------------------------

import ../../types
import ../types
import ../level0/bytes
import ./padding
import ./algorithms
import ../../byte_codec
import runePragmas

proc slotMask*(i: int): uint8 {.role: helper.} =
  ## i: zero-based path slot. Slot 0 is the most-significant bit.
  if i < 0 or i >= ameMaxAlgorithmSlots:
    raise newException(ValueError, "AME algorithm slot must be in 0..7")
  result = 1'u8 shl (ameMaxAlgorithmSlots - 1 - i)

proc validAmeKemMask*(A: AmeKemAlgorithms): uint8 {.role: helper.} =
  ## A: layout whose occupied slots become one MSB-first mask.
  var i: int = 0
  while i < int(A.length):
    result = result or slotMask(i)
    i = i + 1

proc sortedByWireId*[T: enum](A: openArray[T]): seq[T] {.role: helper.} =
  ## A: algorithms in any order -> the same algorithms in wire-id order.
  ##
  ## Every layout is kept in this ONE order, whatever order it was written
  ## in, so the same set always has the same bytes, the same bit positions
  ## and the same key-derivation order on both ends:
  ##
  ##   written   [X25519 0x0F, FireSaber 0x01, X25519 0x0F]
  ##   kept      [FireSaber 0x01, X25519 0x0F, X25519 0x0F]
  ##
  ## Repeated entries stay (side by side); each keeps its own keys.
  var
    i: int = 1
    j: int = 0
    t: T = low(T)
  result = @A
  while i < result.len:
    t = result[i]
    j = i - 1
    while j >= 0 and ord(result[j]) > ord(t):
      result[j + 1] = result[j]
      j = j - 1
    result[j + 1] = t
    i = i + 1

proc requireWireOrder*(previous, id: uint8, what: string) {.role: parser.} =
  ## previous/id: two neighbouring ids read off the wire. A layout is only
  ## ever sent sorted, so one out of order is refused: otherwise the same set
  ## could arrive as two different byte strings and two different keys.
  if id < previous:
    raise newException(ValueError, "AME " & what &
      " layout is not in wire-id order")

proc `[]`*(A: AmeKemAlgorithms, i: int): AmeKemAlgorithm {.role: parser.} =
  ## A/i: immutable KEM layout and occupied slot index.
  if i < 0 or i >= int(A.length):
    raise newException(IndexDefect, "AME KEM layout slot is out of bounds")
  result = A.algorithms[i]

proc kemLayoutsEquivalent*(A, B: AmeKemAlgorithms): bool {.role: parser.} =
  ## A/B: exact KEM layouts compared including order and repetitions.
  var i: int = 0
  if A.length != B.length:
    return false
  result = true
  while i < int(A.length):
    if A.algorithms[i] != B.algorithms[i]:
      return false
    i = i + 1

proc requireExchangeTierShape*(t: AmeMaskTier) {.role: parser.} =
  ## t: target tier shape checked without the non-KEM suite layout.
  if t.tierId == 0'u32 or t.masks[afKem] == 0'u8 or
      t.masks[afCipher] == 0'u8 or t.masks[afMac] == 0'u8 or
      t.masks[afHash] == 0'u8 or t.masks[afSignature] == 0'u8 or
      t.masks[afKdf] == 0'u8:
    raise newException(ValueError, "AME exchange target tier is incomplete")

proc algorithmSlotSelected*(m: uint8, i: int): bool {.role: parser.} =
  ## m/i: MSB-first mask and zero-based path slot.
  result = (m and slotMask(i)) != 0'u8

proc exchangeIds*(A: AmeKemAlgorithms, m: uint8): seq[AmeKemAlgorithm] {.
    role: parser.} =
  ## A/m: an exchange mask -> the algorithm of every slot in it, in slot
  ## (and so wire-id) order.
  var i: int = 0
  while i < int(A.length):
    if algorithmSlotSelected(m, i):
      result.add(A.algorithms[i])
    i = i + 1

proc initAmeExchangeRequest*(A: AmeKemAlgorithms, targetTier: AmeMaskTier,
    exchangeMask: uint8,
    params: AmeRuntimeParams = AmeRuntimeParams(authTagLen: aatl32),
    proof: AmeExchangeProof = aepFrame):
    AmeExchangeRequest {.role: configurator.} =
  ## A/targetTier: immutable KEM layout and complete next-epoch selection.
  ## exchangeMask: target KEM slots receiving fresh secrets; zero is permitted.
  ## params: tunables the next epoch should adopt on both sides.
  ## proof: how the request and its reply are proved (AmeExchangeProof).
  var occupied: uint8 = validAmeKemMask(A)
  requireExchangeTierShape(targetTier)
  if (targetTier.masks[afKem] and not occupied) != 0'u8:
    raise newException(ValueError, "AME target KEM mask selects an empty slot")
  if (exchangeMask and not targetTier.masks[afKem]) != 0'u8:
    raise newException(ValueError,
      "AME exchange mask must be contained in the target KEM mask")
  result.targetTier = targetTier
  result.exchangeMask = exchangeMask
  result.exchangeIds = exchangeIds(A, exchangeMask)
  result.params = params
  result.proof = proof

proc initAmeExchangeRequest*(A: AmeKemAlgorithms, targetTier: AmeMaskTier,
    I: openArray[int]): AmeExchangeRequest {.role: configurator.} =
  ## A/targetTier/I: layout, next tier, and fresh/rekeyed slot indices.
  var
    i: int = 0
    m: uint8 = 0'u8
  while i < I.len:
    if I[i] < 0 or I[i] >= int(A.length):
      raise newException(ValueError, "AME exchange slot is outside the layout")
    m = m or slotMask(I[i])
    i = i + 1
  result = initAmeExchangeRequest(A, targetTier, m)

## ╭⟢ which KEMs run an exchange: ids on the wire
##
## A request names the KEMs that run an exchange now by their one-byte ids,
## not by bit position:
##
##   tier id (u32 LE) | 6 masks | n | id 1 .. id n | proof | tag len | padding
##
##   "one more LightSaber exchange"      n = 1   0B
##   "both X25519 instances"             n = 2   0F 0F
##
## Both ends turn the ids back into slots the same way. Each id takes one
## instance of that KEM that the target selection switches on:
##
##   1. an instance being switched on NOW first (it has no secret yet and
##      must get one),
##   2. then the lowest instance that is already on.
##
## Naming a KEM more often than the target switches it on is refused. The
## requester runs the same rule on its own request before sending it
## (`canonicalExchangeMask`), so both ends always feed the same stacks.

proc firstSlotOf(A: AmeKemAlgorithms, a: AmeKemAlgorithm,
    allowed: uint8): int {.role: parser.} =
  ## A/a/allowed: the lowest slot holding `a` inside `allowed`, or -1.
  var i: int = 0
  result = -1
  while i < int(A.length):
    if A.algorithms[i] == a and algorithmSlotSelected(allowed, i):
      return i
    i = i + 1

proc exchangeSlotFor(A: AmeKemAlgorithms, a: AmeKemAlgorithm,
    target, current, taken: uint8): int {.role: parser.} =
  ## A/a/target/current/taken: the slot one named id feeds (rule above).
  result = firstSlotOf(A, a, target and not current and not taken)
  if result < 0:
    result = firstSlotOf(A, a, target and not taken)
  if result < 0:
    raise newException(ValueError, "AME exchange names " & $a &
      " more often than the target selection switches it on")

proc exchangeMaskFromIds*(A: AmeKemAlgorithms, target, current: uint8,
    ids: openArray[AmeKemAlgorithm]): uint8 {.role: parser.} =
  ## A/target/current: layout, target and current KEM masks.
  ## ids: the KEMs that run an exchange now -> the slots they feed.
  for a in ids:
    result = result or slotMask(exchangeSlotFor(A, a, target, current, result))

proc canonicalExchangeMask*(A: AmeKemAlgorithms, target, current,
    m: uint8): uint8 {.role: parser.} =
  ## A/target/current/m: the mask the PEER will read back from `m`'s ids.
  ## Differs from `m` only between instances of the same KEM.
  result = exchangeMaskFromIds(A, target, current, exchangeIds(A, m))

proc generateAmeExchangeKeys*(A: AmeKemAlgorithms,
    r: AmeExchangeRequest): AmeExchangeKeys {.role: orchestrator.} =
  ## A/r: immutable slots and exact fresh exchanges receiving keypairs.
  var
    i: int = 0
    keypair: AmeKeypair = default(AmeKeypair)
  discard initAmeExchangeRequest(A, r.targetTier, r.exchangeMask)
  result.request = r
  while i < int(A.length):
    if algorithmSlotSelected(r.exchangeMask, i):
      keypair = ameKemKeypair(A[i])
      result.publicKeys.add(keypair.publicKey)
      result.secretKeys.add(keypair.secretKey)
    i = i + 1

proc selectedAlgorithmCount*(r: AmeExchangeRequest): int {.role: parser.} =
  ## r: exchange request whose selected KEM slots are counted.
  var i: int = 0
  while i < ameMaxAlgorithmSlots:
    if algorithmSlotSelected(r.exchangeMask, i):
      result = result + 1
    i = i + 1

proc sealAmeExchange*(A: AmeKemAlgorithms, r: AmeExchangeRequest,
    publicKeys: openArray[ByteSeq]): AmeExchangeResult {.role: orchestrator.} =
  ## A/r/publicKeys: immutable slots, fresh selectors, and receiver keys.
  var
    i: int = 0
    j: int = 0
    env: AmeKemCipher = default(AmeKemCipher)
    wire: AmeKemEnvelope = default(AmeKemEnvelope)
  discard initAmeExchangeRequest(A, r.targetTier, r.exchangeMask)
  if publicKeys.len != selectedAlgorithmCount(r):
    raise newException(ValueError, "AME exchange public-key count mismatch")
  result.request = r
  while i < int(A.length):
    if algorithmSlotSelected(r.exchangeMask, i):
      env = sealAmeKem(A[i], publicKeys[j])
      wire.ciphertext = env.envelope.ciphertext
      wire.senderPublicKey = env.envelope.senderPublicKey
      result.envelopes.add(wire)
      result.sharedSecrets.add(env.sharedSecret)
      j = j + 1
    i = i + 1

proc openAmeExchange*(A: AmeKemAlgorithms, r: AmeExchangeRequest,
    E: openArray[AmeKemEnvelope],
    secretKeys: openArray[ByteSeq]): seq[ByteSeq] {.role: orchestrator.} =
  ## A/r/E/secretKeys: immutable slots and selected rows to decapsulate.
  var
    i: int = 0
    j: int = 0
    env: AmeKemCipher = default(AmeKemCipher)
    n: int = selectedAlgorithmCount(r)
  discard initAmeExchangeRequest(A, r.targetTier, r.exchangeMask)
  if E.len != n or secretKeys.len != n:
    raise newException(ValueError, "AME exchange secret-key count mismatch")
  while i < int(A.length):
    if algorithmSlotSelected(r.exchangeMask, i):
      env.envelope.ciphertext = E[j].ciphertext
      env.envelope.senderPublicKey = E[j].senderPublicKey
      result.add(openAmeKem(A[i], env, secretKeys[j]))
      j = j + 1
    i = i + 1

proc initAmeExchangeState*(A: AmeKemAlgorithms): AmeExchangeState {.
    role: configurator.} =
  ## A: immutable exact KEM layout for this state.
  if A.length == 0 or A.length > ameMaxAlgorithmSlots:
    raise newException(ValueError, "AME exchange state layout is invalid")
  result.algorithms = A

proc answerAmeExchangeOffer*(A: AmeKemAlgorithms, o: AmeExchangeOffer): tuple[
    reply: AmeExchangeReply, sharedSecrets: seq[ByteSeq]] {.
    role: orchestrator.} =
  ## A/o: immutable layout and validated offer to encapsulate.
  var sealed: AmeExchangeResult = sealAmeExchange(A, o.request, o.publicKeys)
  result.reply.requestId = o.requestId
  result.reply.baseEpochId = o.baseEpochId
  result.reply.request = o.request
  result.reply.envelopes = sealed.envelopes
  result.sharedSecrets = sealed.sharedSecrets

proc openAmeExchangeReply*(A: AmeKemAlgorithms, o: AmeExchangeOffer,
    r: AmeExchangeReply,
    secretKeys: openArray[ByteSeq]): seq[ByteSeq] {.role: orchestrator.} =
  ## A/o/r/secretKeys: layout, original offer, exact reply, and private keys.
  if r.requestId != o.requestId or r.baseEpochId != o.baseEpochId or
      r.request.exchangeMask != o.request.exchangeMask or
      r.request.targetTier != o.request.targetTier:
    raise newException(ValueError, "AME exchange reply transaction mismatch")
  result = openAmeExchange(A, r.request, r.envelopes, secretKeys)

proc initAmeExchangeOffer*(requestId, baseEpochId: uint32,
    r: AmeExchangeRequest, publicKeys: openArray[ByteSeq]): AmeExchangeOffer {.
    role: configurator.} =
  ## requestId/baseEpochId/r/publicKeys: replay-bound receiver exchange offer.
  if requestId == 0'u32 or publicKeys.len != selectedAlgorithmCount(r):
    raise newException(ValueError, "AME exchange offer is invalid")
  result.requestId = requestId
  result.baseEpochId = baseEpochId
  result.request = r
  result.publicKeys = @publicKeys

