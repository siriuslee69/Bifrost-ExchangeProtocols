## -------------------------------------------------------------------------
## AME Types: agreement and key exchange records
## -------------------------------------------------------------------------
##
## One subject of ame/types.nim (which imports and exports every part).

import ../types
import ../transport/types as transport_types
import ../dac/types as dac_types
import protocols/containers/answer
import runePragmas
import ./types_suite

type
  AmeAgreementProposal* {.role: preparedData.} = object
    proposalId*: uint32
    layout*: AmeSuiteLayout
    initialTier*: AmeMaskTier

  AmeAgreementDecision* {.role: preparedData.} = object
    proposalId*: uint32
    accepted*: bool
    selectionHash*: ByteSeq
    reason*: string

  ## How the two ends prove an in-session exchange request and its reply.
  ##
  ##   aepFrame       nothing extra (DEFAULT). The frame carrying the request
  ##                  is sealed and tagged by the session ratchet; only the
  ##                  two ends hold its keys, so that tag already proves who
  ##                  sent it. The `signatures` field stays empty.
  ##   aepSignatures  one signature per switched-on signature slot (the AM1S
  ##                  way): proof tied to a long-term identity key. Only for
  ##                  sessions that hold signature keys.
  ##
  ## Either way the frame carrying it is sealed by the session's ratchet, so
  ## the public keys and ciphertexts inside are never readable on the wire.
  AmeExchangeProof* = enum
    aepFrame = 0'u8,
    aepSignatures = 1'u8

  AmeExchangeRequest* {.role: preparedData.} = object
    targetTier*: AmeMaskTier
    exchangeMask*: uint8
      ## Which KEM slots run an exchange now.
    exchangeIds*: seq[AmeKemAlgorithm]
      ## The same slots as their algorithms -- what travels on the wire
      ## (`encodeAmeExchangeRequest`). Filled by `initAmeExchangeRequest`.
    proof*: AmeExchangeProof
    params*: AmeRuntimeParams
      ## Tunables the initiator wants the next epoch to use. The responder
      ## adopts them, so both sides rotate onto the same values instead of
      ## each following its own observer.

  AmeKeypair* {.role: preparedData.} = object
    ## One KEM or signature key pair, as the primitive gave it.
    ##   publicKey   goes to the other side
    ##   secretKey   stays here; cleared when the pair is no longer needed
    publicKey*: ByteSeq
    secretKey*: ByteSeq

  AmeKemEnvelope* {.role: preparedData.} = object
    ciphertext*: ByteSeq
    senderPublicKey*: ByteSeq

  AmeExchangeKeys* {.role: preparedData.} = object
    request*: AmeExchangeRequest
    publicKeys*: seq[ByteSeq]
    secretKeys*: seq[ByteSeq]

  AmeExchangeResult* {.role: preparedData.} = object
    request*: AmeExchangeRequest
    envelopes*: seq[AmeKemEnvelope]
    sharedSecrets*: seq[ByteSeq]

  AmeExchangeOffer* {.role: preparedData.} = object
    requestId*: uint32
    baseEpochId*: uint32
    request*: AmeExchangeRequest
    publicKeys*: seq[ByteSeq]
    signatures*: seq[ByteSeq]

  AmeExchangeReply* {.role: preparedData.} = object
    requestId*: uint32
    baseEpochId*: uint32
    request*: AmeExchangeRequest
    envelopes*: seq[AmeKemEnvelope]
    signatures*: seq[ByteSeq]

  ## AmeExchangeState: what each KEM slot has accumulated, not what it last
  ## agreed.
  ##
  ## `stackedSecrets[i]` is NOT the shared secret slot i most recently
  ## produced. It is that secret hashed together with everything the slot
  ## produced before it, so the slot's contribution to the key schedule only
  ## ever gets deeper:
  ##
  ##   first exchange   stack = H( binder, slot, algorithm, 1, secret1 )
  ##   rotation         stack = H( H(stack), binder, slot, algorithm, 2, secret2 )
  ##   rotation         stack = H( H(stack), binder, slot, algorithm, 3, secret3 )
  ##
  ## What that buys: breaking ONE exchange is no longer enough. An attacker
  ## who recovers `secret3` outright -- a broken KEM, a bad random number, a
  ## future machine -- still holds nothing, because the key hangs off the whole
  ## stack and the rest of it is unreachable from `secret3` alone.
  ##
  ## What it costs nothing of: forward secrecy. The old value is erased the
  ## moment the new one is built, and the new one is a one-way image of it, so
  ## a machine seized today still cannot read yesterday.
  ##
  ## `generation[i]` is how deep slot i's stack is -- one per exchange it has
  ## absorbed. It is bound into every key, so two sessions that reached the
  ## same bytes by different routes never share a key.
  AmeExchangeState* {.role: truthState.} = object
    algorithms*: AmeKemAlgorithms
    activeMask*: uint8
    generation*: array[ameMaxAlgorithmSlots, uint32]
    stackedSecrets*: array[ameMaxAlgorithmSlots, ByteSeq]


template assignAmeKeypair*(call: untyped) {.role: helper.} =
  ## call: a Tyr keypair call whose public/secret pair fills `result`.
  ## The one template for every KEM and every signature slot: their key-pair
  ## objects both hold `publicKey` and `secretKey`.
  var k = call
  result.publicKey = k.publicKey
  result.secretKey = k.secretKey
