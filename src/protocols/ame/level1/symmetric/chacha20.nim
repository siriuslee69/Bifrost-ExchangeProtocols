## -------------------------------------------------------------------------
## AME ChaCha20 <- the ChaCha20 and XChaCha20 cipher slots
## -------------------------------------------------------------------------
##
## Same core, two nonce sizes: ChaCha20 takes 12 bytes, XChaCha20 takes 24
## and folds the extra into a derived subkey. One primitive, both slots.

import tyr/ciphers/chacha20 as tyr_chacha
import tyr/ciphers/xchacha20 as tyr_xchacha

import ../../types
import runePragmas

proc chachaAmeXorInPlace*(a: AmeCipherAlgorithm, key, nonce: openArray[byte],
    buf: var openArray[byte]) {.role: encryptor.} =
  ## a/key/nonce: which of the two slots, plus stream-cipher inputs. buf: the
  ## bytes, changed where they stand. XOR is its own inverse, so this seals
  ## and opens with the same call.
  case a
  of acaXChaCha20: tyr_xchacha.xchacha20XorInPlace(key, nonce, 0'u32, buf)
  of acaChaCha20: tyr_chacha.chacha20XorInPlace(key, nonce, 0'u32, buf)
  else:
    raise newException(ValueError, "AME cipher slot is not ChaCha20")
