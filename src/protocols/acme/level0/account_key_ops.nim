## ---------------------------------------------------------------------
## ACME account key <- the key the CA knows us by
## ---------------------------------------------------------------------
##
## The first time we talk to a CA we make a P-256 key and register its public half.
## Afterwards every request is signed with it; the CA has no password to check.
## Lose the key and the account is lost (a new one is made; the old orders are
## not needed). So the caller keeps it, in a file only it can read:
##
##   newAccountKey()  ──▶  accountKeyToPem(k)  ──▶  account.pem  (mode 0600)
##   account.pem      ──▶  accountKeyFromPem(text) ──▶  the same key, next run

import tyr/certs/ec_private_key
import tyr/helpers/bigint
import tyr/signatures/ecdsa_p256
import ../types
import runePragmas

proc accountKeyFromScalar*(d: BigInt): AcmeAccountKey {.role: truthBuilder.} =
  ## d: a private scalar in 1 .. n-1 -> the key with its public half.
  result = AcmeAccountKey(d: d, pub: p256PublicFromScalar(d))

proc newAccountKey*(): AcmeAccountKey {.role: dataFetcher.} =
  ## -> a new key from the operating system's randomness.
  result = accountKeyFromScalar(p256RandomScalar())

proc accountKeyToPem*(K: AcmeAccountKey): string {.role: dataWriter.} =
  ## K -> the text of the key file (`EC PRIVATE KEY`).
  result = encodeEcPrivateKeyPem(K.d)

proc accountKeyFromPem*(s: string): tuple[ok: bool, key: AcmeAccountKey, err: string] {.
    role: parser.} =
  ## s: the text of a key file -> the key, or why it cannot be one.
  var
    r: tuple[ok: bool, d: BigInt, err: string] = parseEcPrivateKeyPem(s)
  result = (false, AcmeAccountKey(), r.err)
  if r.ok:
    result = (true, accountKeyFromScalar(r.d), "")
