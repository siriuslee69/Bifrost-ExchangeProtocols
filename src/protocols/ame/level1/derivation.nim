## -------------------------------------------------------------------------
## AME Derivation <- selected KEM secrets and tier-selected KDF overlays
## -------------------------------------------------------------------------

import ./symmetric




import ../../types
import ../types
import ../level0/bytes
import ./exchange_paths
import ./secret_stack
import ./suites
import ../../byte_codec
import runePragmas

proc deriveKdfLayer(a: AmeKdfAlgorithm, seed: openArray[byte],
    outLen: int): ByteSeq {.role: helper.} =
  ## a/seed/outLen: selected KDF primitive, bound seed, and output length.
  var
    layerSeed: ByteSeq = @[]
  appendAmeLabel(layerSeed, "AME-KDF-LAYER-v1")
  layerSeed.add(uint8(ord(a)))
  appendU32Le(layerSeed, uint32(seed.len))
  appendBytes(layerSeed, seed)
  result = ameKdfBytes(a, layerSeed, outLen)
  secureClearAmeBytes(layerSeed)

proc runKdfs(L: AmeSuiteLayout, t: AmeMaskTier, seed: ByteSeq,
    outLen: int): ByteSeq {.role: truthBuilder, tag: "cryptoBoundary".} =
  ## L/t/seed/outLen: every switched-on KDF slot run over the same seed, the
  ## results XORed together: breaking one KDF is not enough.
  var
    layer: ByteSeq = @[]
  result = newSeq[uint8](outLen)
  for i in 0 ..< int(L.kdfs.length):
    if not algorithmSlotSelected(t.masks[afKdf], i):
      continue
    layer = deriveKdfLayer(L.kdfs.algorithms[i], seed, outLen)
    xorAmeInto(result, layer)
    secureClearAmeBytes(layer)

proc deriveAmeKey*(S: AmeExchangeState, L: AmeSuiteLayout, t: AmeMaskTier,
    outLen: int, context: openArray[byte] = []): ByteSeq {.role: truthBuilder.} =
  ## S/L/t: established KEM state, immutable layout, and active mask tier.
  ## outLen/context: requested key length and transcript/domain context.
  var
    seed: ByteSeq = @[]
    layoutBytes: ByteSeq = @[]
  if outLen <= 0:
    raise newException(ValueError, "AME key length must be positive")
  validateAmeTier(L, t)
  if not kemLayoutsEquivalent(S.algorithms, L.kems):
    raise newException(ValueError, "AME KDF layout and exchange state differ")
  if (t.masks[afKem] and not S.activeMask) != 0'u8:
    raise newException(ValueError, "AME tier selected an unavailable KEM secret")
  layoutBytes = encodeAmeSuiteLayout(L)
  appendAmeLabel(seed, "AME-MASK-TIER-KEY-v2")
  appendU32Le(seed, uint32(layoutBytes.len))
  appendBytes(seed, layoutBytes)
  appendBytes(seed, encodeAmeMaskTier(t))
  appendU32Le(seed, uint32(context.len))
  appendBytes(seed, context)
  appendBytes(seed, buildAmeExchangeSeed(S, t.masks[afKem]))
  result = runKdfs(L, t, seed, outLen)
  secureClearAmeBytes(seed)

proc deriveAmeStorageKey*(L: AmeSuiteLayout, t: AmeMaskTier,
    rootKey, context: openArray[byte], outLen: int): ByteSeq {.
    role: truthBuilder.} =
  ## L/t: the slot selection this material is for, bound into the seed so a
  ## key derived for one selection is useless under another.
  ## rootKey/context/outLen: a caller-owned secret, what it is being used
  ## for, and how many bytes to produce.
  ##
  ## The counterpart to `deriveAmeKey` for bytes that never came from a KEM
  ## exchange -- a passphrase-derived storage key, a key handed over out of
  ## band. Every switched-on KDF slot runs and the results are XORed, exactly
  ## as they are for traffic keys, so breaking one KDF is not enough.
  var
    seed: ByteSeq = @[]
    layoutBytes: ByteSeq = @[]
  if outLen <= 0:
    raise newException(ValueError, "AME key length must be positive")
  if rootKey.len < ameProtectionKeyLen:
    raise newException(ValueError,
      "AME storage root key must contain at least 32 bytes")
  validateAmeTier(L, t)
  layoutBytes = encodeAmeSuiteLayout(L)
  appendAmeLabel(seed, "AME-STORAGE-KEY-v1")
  appendU32Le(seed, uint32(layoutBytes.len))
  appendBytes(seed, layoutBytes)
  appendBytes(seed, encodeAmeMaskTier(t))
  appendU32Le(seed, uint32(rootKey.len))
  appendBytes(seed, rootKey)
  appendU32Le(seed, uint32(context.len))
  appendBytes(seed, context)
  result = runKdfs(L, t, seed, outLen)
  secureClearAmeBytes(seed)

proc deriveAmeLayerKey*(S: AmeExchangeState, L: AmeSuiteLayout,
    t: AmeMaskTier, label: string,
    outLen: int = ameProtectionKeyLen,
    context: openArray[byte] = []): ByteSeq {.
    role: truthBuilder.} =
  ## S/L/t/label/outLen/context: exact tier and external channel binding.
  var
    C: ByteSeq = @[]
  appendAmeLabel(C, label)
  appendU32Le(C, uint32(context.len))
  appendBytes(C, context)
  result = deriveAmeKey(S, L, t, outLen, C)

proc deriveAmeMasterKey*(S: AmeExchangeState, L: AmeSuiteLayout,
    t: AmeMaskTier, outLen: int = ameProtectionKeyLen,
    context: openArray[byte] = []): ByteSeq {.
    role: truthBuilder.} =
  ## S/L/t/outLen/context: exact master-key derivation inputs.
  result = deriveAmeLayerKey(S, L, t, "master", outLen, context)
