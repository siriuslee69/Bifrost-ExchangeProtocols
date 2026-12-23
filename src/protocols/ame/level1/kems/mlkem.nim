## -------------------------------------------------------------------------
## AME ML-KEM <- the ML-KEM KEM slots, mapped onto Tyr
## -------------------------------------------------------------------------

import tyr/kems/mlkem as tyr_mlkem

import ../../../types
import ../../types
import ./types
import runePragmas

proc mlkemVariant(a: AmeKemAlgorithm): tyr_mlkem.MlKemVariant {.role: parser.} =
  ## a: AME slot resolved to the Tyr variant that executes it.
  case a
  of akaMlKem1024: result = tyr_mlkem.mlkem1024
  of akaMlKem768: result = tyr_mlkem.mlkem768
  else:
    raise newException(ValueError, "AME KEM slot is not ML-KEM: " & ameKemName(a))

## writes mlkemAmeKeypair, mlkemAmeSeal and mlkemAmeOpen (see kemCalls)
kemCalls(mlkem, tyr_mlkem)
