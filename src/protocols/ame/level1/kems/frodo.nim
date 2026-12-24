## -------------------------------------------------------------------------
## AME Frodo <- the FrodoKEM slots, mapped onto Tyr
## -------------------------------------------------------------------------

import tyr/kems/frodo as tyr_frodo

import ../../../types
import ../../types
import ./types
import runePragmas

proc frodoVariant(a: AmeKemAlgorithm): tyr_frodo.FrodoVariant {.role: parser.} =
  ## a: AME slot resolved to the Tyr variant that executes it.
  case a
  of akaFrodo1344Aes: result = tyr_frodo.frodo1344aes
  of akaFrodo976Aes: result = tyr_frodo.frodo976aes
  of akaFrodo640Aes: result = tyr_frodo.frodo640aes
  of akaFrodo2688Aes: result = tyr_frodo.frodo2688aes
  of akaFrodo5376Aes: result = tyr_frodo.frodo5376aes
  of akaFrodo2688Shake: result = tyr_frodo.frodo2688shake
  of akaFrodo5376Shake: result = tyr_frodo.frodo5376shake
  of akaFrodo2688S512Aes: result = tyr_frodo.frodo2688s512aes
  of akaFrodo5376S512Aes: result = tyr_frodo.frodo5376s512aes
  of akaFrodo2688S512Shake: result = tyr_frodo.frodo2688s512shake
  of akaFrodo5376S512Shake: result = tyr_frodo.frodo5376s512shake
  else:
    raise newException(ValueError, "AME KEM slot is not Frodo: " & ameKemName(a))

## writes frodoAmeKeypair, frodoAmeSeal and frodoAmeOpen (see kemCalls)
kemCalls(frodo, tyr_frodo)
