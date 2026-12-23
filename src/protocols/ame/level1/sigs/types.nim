## -------------------------------------------------------------------------
## AME Signature Types <- key material, family grouping, and the build set
## -------------------------------------------------------------------------
##
## AME names nine exact signature slots on the wire. They come from four
## implementations ("families"), and an implementation is what costs code:
##
##   family      AME slots it serves
##   ---------   -------------------------------------------------
##   ed25519     Ed25519
##   dilithium   Dilithium44, Dilithium65, Dilithium87
##   falcon      Falcon512, Falcon1024
##   sphincs     SPHINCS+-SHAKE-128f
##
## Two slots are HYBRIDS: they sign twice, once with Ed25519 and once with
## Falcon, and both must verify. A hybrid therefore needs BOTH families in
## the build, which is why this file answers with a `set` rather than a
## single family:
##
##   ameSigInfo[asaEd25519Falcon512Hybrid].families  ->  {asfEd25519, asfFalcon}
##
## This file imports no implementation, so a build that keeps one family
## does not drag in the others.


import ../../../types
import ../../types
import ../algo_info
export algo_info
import runePragmas

type
  AmeSigFamily* = enum
    ## One signature implementation. Selecting a family compiles its code.
    asfEd25519,
    asfDilithium,
    asfFalcon,
    asfSphincs

const
  ameSigFamilyNames*: array[AmeSigFamily, string] = [
    "ed25519", "dilithium", "falcon", "sphincs"]
    ## The family words of -d:bifrostSigs.

  ameSigInfo*: array[AmeSignatureAlgorithm, AmeAlgoInfo[AmeSigFamily]] = [
    asaEd25519: AmeAlgoInfo[AmeSigFamily](name: "Ed25519",
      token: "ed25519", families: {asfEd25519}),
    asaDilithium44: AmeAlgoInfo[AmeSigFamily](name: "Dilithium44",
      token: "dilithium44", families: {asfDilithium}),
    asaDilithium65: AmeAlgoInfo[AmeSigFamily](name: "Dilithium65",
      token: "dilithium65", families: {asfDilithium}),
    asaDilithium87: AmeAlgoInfo[AmeSigFamily](name: "Dilithium87",
      token: "dilithium87", families: {asfDilithium}),
    asaFalcon512: AmeAlgoInfo[AmeSigFamily](name: "Falcon512",
      token: "falcon512", families: {asfFalcon}),
    asaFalcon1024: AmeAlgoInfo[AmeSigFamily](name: "Falcon1024",
      token: "falcon1024", families: {asfFalcon}),
    asaSphincsShake128f: AmeAlgoInfo[AmeSigFamily](name: "SPHINCS+-SHAKE-128f",
      token: "sphincs128f", families: {asfSphincs}),
    asaEd25519Falcon512Hybrid: AmeAlgoInfo[AmeSigFamily](
      name: "Ed25519+Falcon512", token: "ed25519falcon512",
      families: {asfEd25519, asfFalcon}),
    asaEd25519Falcon1024Hybrid: AmeAlgoInfo[AmeSigFamily](
      name: "Ed25519+Falcon1024", token: "ed25519falcon1024",
      families: {asfEd25519, asfFalcon})]
    ## One row per signature slot (algo_info.nim, Def. 1).

proc ameSigName*(a: AmeSignatureAlgorithm): string {.role: parser, inline.} =
  ## a: one signature slot. Its name for a person.
  result = ameSigInfo[a].name

proc ameSigToken*(a: AmeSignatureAlgorithm): string {.role: parser, inline.} =
  ## a: one signature slot. Its word in -d:bifrostSigs.
  result = ameSigInfo[a].token

proc ameSigFamilies*(a: AmeSignatureAlgorithm): set[AmeSigFamily] {.
    role: parser, inline.} =
  ## a: one signature slot. Every family it needs (a hybrid needs two).
  result = ameSigInfo[a].families

proc parseAmeSigSlots*(s: string): set[AmeSignatureAlgorithm] {.role: parser.} =
  ## s: the value of -d:bifrostSigs. The slots it builds (algo_info.nim).
  result = parseAmeSlots(s, ameSigInfo, ameSigFamilyNames, "bifrostSigs")

template sigCalls*(sig, lib: untyped) {.role: helper.} =
  ## Signing and checking, the same in every signature family (as `kemCalls` in
  ## ../kems/types.nim):
  ##
  ##   sigCalls(falcon, tyr_falcon)   writes   falconAmeSign, falconAmeVerify
  ##                                  calling  tyr_falcon.falconTyrSign / Verify
  ##
  ## sig: the family's word. lib: the Tyr module, under the name it was imported as.
  ## The file has `<sig>Variant` before this line. Key pairs stay in each file: the
  ## families take their fixed randomness differently.
  proc `sig AmeSign`*(a: AmeSignatureAlgorithm,
      msg, secretKey: openArray[byte]): ByteSeq {.role: encryptor.} =
    ## a/msg/secretKey: the slot, the bytes to sign, and our secret key.
    result = lib.`sig TyrSign`(`sig Variant`(a), msg, secretKey)

  proc `sig AmeVerify`*(a: AmeSignatureAlgorithm,
      msg, signed, publicKey: openArray[byte]): bool {.role: parser.} =
    ## a/msg/signed/publicKey: the slot and the claim to check.
    result = lib.`sig TyrVerify`(`sig Variant`(a), msg, signed, publicKey)
