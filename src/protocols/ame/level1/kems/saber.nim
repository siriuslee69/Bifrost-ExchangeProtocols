## -------------------------------------------------------------------------
## AME Saber <- the Saber KEM slots, mapped onto Tyr
## -------------------------------------------------------------------------

import tyr/kems/saber as tyr_saber

import ../../../types
import ../../types
import ./types
import ../preset_layout
import runePragmas

proc saberVariant(a: AmeKemAlgorithm): tyr_saber.SaberVariant {.role: parser.} =
  ## a: AME slot resolved to the Tyr variant that executes it.
  case a
  of akaFireSaber: result = tyr_saber.fireSaber
  of akaSaber: result = tyr_saber.saber
  of akaLightSaber: result = tyr_saber.lightSaber
  of akaSaber8: result = tyr_saber.saber8
  of akaSaber16: result = tyr_saber.saber16
  else:
    raise newException(ValueError, "AME KEM slot is not Saber: " & ameKemName(a))

proc saberSlotBuilt*(a: AmeKemAlgorithm): bool {.role: parser.} =
  ## a: Saber slot. Tyr's `-d:saberMaxRank` can leave the larger parameter
  ## sets out, so the family being built does not mean every slot is:
  ##
  ##   -d:saberMaxRank   Light  Saber  Fire   Saber-8  Saber-16
  ##   ---------------   -----  -----  -----  -------  --------
  ##   16 (default)      yes    yes    yes    yes      yes
  ##   8                 yes    yes    yes    yes      no
  ##   4                 yes    yes    yes    no       no
  ##   3                 yes    yes    no     no       no
  ##   2                 yes    no     no     no       no
  result = tyr_saber.saberVariantBuilt(saberVariant(a))

proc presetSaberTooLarge(): string {.compileTime, role: parser.} =
  ## The first Saber slot the pinned layout names that Tyr's
  ## -d:saberMaxRank cannot run, as a build error message; "" when none.
  ## Unlike a missing family this cannot be fixed by compiling more: the
  ## rank sizes Tyr's arrays, so the flag itself has to change.
  for a in presetKemSlots:
    if ameKemFamily(a) == akfSaber and not saberSlotBuilt(a):
      return "the layout pinned in " & presetLayoutSource & " uses " &
        ameKemName(a) & ", but -d:saberMaxRank=" & $tyr_saber.saberMaxRank &
        " is too small for it. Raise saberMaxRank in the preset, or pin a " &
        "smaller Saber slot."

when presetSaberTooLarge().len > 0:
  {.error: presetSaberTooLarge().}

## writes saberAmeKeypair, saberAmeSeal and saberAmeOpen (see kemCalls)
kemCalls(saber, tyr_saber)
