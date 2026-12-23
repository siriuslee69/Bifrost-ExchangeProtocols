## -------------------------------------------------------------------------
## AME SPHINCS+ <- the hash-based signature slot, mapped onto Tyr
## -------------------------------------------------------------------------

import tyr/signatures/sphincs as tyr_sphincs

import ../../../types
import ../../types
import ./types
import runePragmas

proc sphincsVariant(a: AmeSignatureAlgorithm): tyr_sphincs.SphincsVariant {.
    role: parser.} =
  ## a: AME slot resolved to the Tyr variant that executes it.
  case a
  of asaSphincsShake128f: result = tyr_sphincs.sphincsShake128fSimple
  else:
    raise newException(ValueError,
      "AME signature slot is not SPHINCS+: " & ameSigName(a))

proc sphincsAmeKeypair*(a: AmeSignatureAlgorithm,
    seed: openArray[byte] = []): AmeKeypair {.role: truthBuilder.} =
  ## a/seed: SPHINCS+ slot, and optional fixed randomness.
  assignAmeKeypair(tyr_sphincs.sphincsTyrKeypair(sphincsVariant(a), @seed))

## writes sphincsAmeSign and sphincsAmeVerify (see sigCalls)
sigCalls(sphincs, tyr_sphincs)
