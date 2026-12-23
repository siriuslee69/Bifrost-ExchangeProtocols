## -------------------------------------------------------------------------
## AME Dilithium <- the ML-DSA signature slots, mapped onto Tyr
## -------------------------------------------------------------------------

import tyr/signatures/dilithium as tyr_dilithium

import ../../../types
import ../../types
import ./types
import runePragmas

proc dilithiumVariant(a: AmeSignatureAlgorithm):
    tyr_dilithium.DilithiumVariant {.role: parser.} =
  ## a: AME slot resolved to the Tyr variant that executes it.
  case a
  of asaDilithium44: result = tyr_dilithium.dilithium44
  of asaDilithium65: result = tyr_dilithium.dilithium65
  of asaDilithium87: result = tyr_dilithium.dilithium87
  else:
    raise newException(ValueError,
      "AME signature slot is not Dilithium: " & ameSigName(a))

proc dilithiumAmeKeypair*(a: AmeSignatureAlgorithm,
    seed: openArray[byte] = []): AmeKeypair {.role: truthBuilder.} =
  ## a/seed: Dilithium slot, and optional fixed randomness.
  assignAmeKeypair(tyr_dilithium.dilithiumTyrKeypair(dilithiumVariant(a),
    @seed))

## writes dilithiumAmeSign and dilithiumAmeVerify (see sigCalls)
sigCalls(dilithium, tyr_dilithium)
