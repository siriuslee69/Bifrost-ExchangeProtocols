## -------------------------------------------------------------------------
## AME AES <- the AES-CTR cipher slot
## -------------------------------------------------------------------------

import tyr/ciphers/aes_ctr as tyr_aes

import runePragmas

proc aesAmeXorInPlace*(key, nonce: openArray[byte],
    buf: var openArray[byte]) {.role: encryptor.} =
  ## key/nonce/buf: counter-mode inputs; buf is changed where it stands. XOR is
  ## its own inverse, so this seals and opens with the same call.
  var
    s: AesCtrState = initAesCtrState(key, nonce)
  aesCtrXorInPlace(s, buf)
  s.clear()
