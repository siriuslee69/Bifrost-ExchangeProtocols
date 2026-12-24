## -------------------------------------------------------------------------
## AME ML-KEM <- the ML-KEM KEM slots, mapped onto Tyr
## -------------------------------------------------------------------------

import tyr/kems/mlkem as tyr_mlkem

import ../../../types
import ../../types
import ./types
import ../preset_layout
import runePragmas

proc mlkemVariant(a: AmeKemAlgorithm): tyr_mlkem.MlKemVariant {.role: parser.} =
  ## a: AME slot resolved to the Tyr variant that executes it.
  case a
  of akaMlKem1024: result = tyr_mlkem.mlkem1024
  of akaMlKem768: result = tyr_mlkem.mlkem768
  of akaMlKem2048: result = tyr_mlkem.mlkem2048
  of akaMlKem4096: result = tyr_mlkem.mlkem4096
  else:
    raise newException(ValueError, "AME KEM slot is not ML-KEM: " & ameKemName(a))

proc mlkemSlotBuilt*(a: AmeKemAlgorithm): bool {.role: parser.} =
  ## a: ML-KEM slot. Tyr's `-d:mlkemMaxK` can leave the larger parameter sets
  ## out (4 = FIPS 203 sets only, 8 = + ML-KEM-2048, 16 = + ML-KEM-4096).
  result = tyr_mlkem.mlkemVariantBuilt(mlkemVariant(a))

proc presetMlKemTooLarge(): string {.compileTime, role: parser.} =
  ## The first ML-KEM slot the pinned layout names that Tyr's -d:mlkemMaxK
  ## cannot run, as a build error message; "" when none.
  for a in presetKemSlots:
    if ameKemFamily(a) == akfMlKem and not mlkemSlotBuilt(a):
      return "the layout pinned in " & presetLayoutSource & " uses " &
        ameKemName(a) & ", but -d:mlkemMaxK=" & $tyr_mlkem.mlkemMaxK &
        " is too small for it. Raise mlkemMaxK in the preset, or pin a " &
        "smaller ML-KEM slot."

when presetMlKemTooLarge().len > 0:
  {.error: presetMlKemTooLarge().}

## writes mlkemAmeKeypair, mlkemAmeSeal and mlkemAmeOpen (see kemCalls)
kemCalls(mlkem, tyr_mlkem)
