## -------------------------------------------------------------------------
## AME NTRU <- the NTRU KEM slots, mapped onto Tyr
## -------------------------------------------------------------------------

import tyr/kems/ntru as tyr_ntru

import ../../../types
import ../../types
import ./types
import runePragmas

proc ntruVariant(a: AmeKemAlgorithm): tyr_ntru.NtruVariant {.role: parser.} =
  ## a: AME slot resolved to the Tyr variant that executes it.
  case a
  of akaNtruHps4096821: result = tyr_ntru.ntruHps4096821
  of akaNtruHps2048677: result = tyr_ntru.ntruHps2048677
  of akaNtruHps2048509: result = tyr_ntru.ntruHps2048509
  of akaNtruHps40961229: result = tyr_ntru.ntruHps40961229
  else:
    raise newException(ValueError, "AME KEM slot is not NTRU: " & ameKemName(a))

## writes ntruAmeKeypair, ntruAmeSeal and ntruAmeOpen (see kemCalls)
kemCalls(ntru, tyr_ntru)
