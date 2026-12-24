## -------------------------------------------------------------------------
## AME KEM Types <- key material shapes, family grouping, and the build set
## -------------------------------------------------------------------------
##
## AME names twenty-eight exact KEM slots on the wire. Those twenty-eight names
## come from only six implementations ("families"), and an implementation is
## what costs code space:
##
##   family      AME slots it serves
##   ---------   ---------------------------------------------------------------
##   x25519      X25519
##   mlkem       ML-KEM-1024, ML-KEM-768, ML-KEM-2048 (2x), ML-KEM-4096 (4x)
##   saber       FireSaber, Saber, LightSaber, Saber-8 (2x), Saber-16 (4x)
##   ntru        NTRU-HPS-4096-821, -2048-677, -2048-509, -4096-1229
##   frodo       FrodoKEM-1344/976/640-AES, -2688/5376-{AES,SHAKE}, -2688/5376-S512-{AES,SHAKE}
##   hqc         HQC-5, HQC-3, HQC-1   (Classic McEliece until 2026-10-16)
##
## A build selects slots: a family word (`saber`) takes all of a family's
## slots, a slot word (`lightsaber`) exactly one. What is COMPILED is the
## families of the chosen slots; what may RUN is only the chosen slots, and
## a slot left out is refused like a missing family. Where a family's
## buffers grow with its largest slot (Saber, ML-KEM), picking a smaller slot
## also shrinks the build: config.nims sets Tyr's -d:saberMaxRank and
## -d:mlkemMaxK from it. This file holds the grouping plus the two material
## shapes, and deliberately imports no implementation.


import ../../../types
import ../../types
import ../algo_info
export algo_info
import runePragmas

type
  AmeKemFamily* = enum
    ## One KEM implementation. Selecting a family compiles its code; the
    ## exact slots above then become usable.
    akfX25519,
    akfMlKem,
    akfSaber,
    akfNtru,
    akfFrodo,
    akfHqc

  AmeKemCipher* {.role: preparedData.} = object
    ## One local KEM result: a wire envelope and its shared secret.
    envelope*: AmeKemEnvelope
    sharedSecret*: ByteSeq

template assignAmeCipher*(call: untyped) {.role: helper.} =
  ## call: a Tyr encapsulation call whose ciphertext and secret fill `result`.
  var e = call
  result.envelope.ciphertext = e.ciphertext
  result.sharedSecret = e.sharedSecret

template kemCalls*(kem, lib: untyped) {.role: helper.} =
  ## The three calls every KEM family has, written once. A name in backticks is put
  ## together from its words, with `kem` filled in:
  ##
  ##   kemCalls(hqc, tyr_hqc)   writes   hqcAmeKeypair, hqcAmeSeal, hqcAmeOpen
  ##                            calling  tyr_hqc.hqcTyrKeypair / Encaps / Decaps
  ##
  ## kem: the family's word, as in ameKemFamilyNames. lib: the Tyr module, under the
  ## name it was imported as. The file has `<kem>Variant` before this line.
  proc `kem AmeKeypair`*(a: AmeKemAlgorithm): AmeKeypair {.role: truthBuilder.} =
    ## a: the slot to make a key pair for, independent of every other slot's.
    assignAmeKeypair(lib.`kem TyrKeypair`(`kem Variant`(a)))

  proc `kem AmeSeal`*(a: AmeKemAlgorithm,
      publicKey: openArray[byte]): AmeKemCipher {.role: encryptor.} =
    ## a/publicKey: the slot and the receiver's public key.
    assignAmeCipher(lib.`kem TyrEncaps`(`kem Variant`(a), publicKey))

  proc `kem AmeOpen`*(a: AmeKemAlgorithm, env: AmeKemCipher,
      secretKey: openArray[byte]): ByteSeq {.role: decryptor.} =
    ## a/env/secretKey: the slot, the received envelope, and our secret key.
    result = lib.`kem TyrDecaps`(`kem Variant`(a), secretKey,
      env.envelope.ciphertext)

const
  ameKemFamilyNames*: array[AmeKemFamily, string] = [
    "x25519", "mlkem", "saber", "ntru", "frodo", "hqc"]
    ## The family words of -d:bifrostKems.

  ameKemInfo*: array[AmeKemAlgorithm, AmeAlgoInfo[AmeKemFamily]] = [
    akaFireSaber: AmeAlgoInfo[AmeKemFamily](name: "FireSaber",
      token: "firesaber", families: {akfSaber}),
    akaNtruHps4096821: AmeAlgoInfo[AmeKemFamily](name: "NTRU-HPS-4096-821",
      token: "ntru821", families: {akfNtru}),
    akaMlKem1024: AmeAlgoInfo[AmeKemFamily](name: "ML-KEM-1024",
      token: "mlkem1024", families: {akfMlKem}),
    akaFrodo1344Aes: AmeAlgoInfo[AmeKemFamily](name: "FrodoKEM-1344-AES",
      token: "frodo1344", families: {akfFrodo}),
    akaHqc5: AmeAlgoInfo[AmeKemFamily](name: "HQC-5",
      token: "hqc5", families: {akfHqc}),
    akaSaber: AmeAlgoInfo[AmeKemFamily](name: "Saber",
      token: "saber3", families: {akfSaber}),
    akaNtruHps2048677: AmeAlgoInfo[AmeKemFamily](name: "NTRU-HPS-2048-677",
      token: "ntru677", families: {akfNtru}),
    akaMlKem768: AmeAlgoInfo[AmeKemFamily](name: "ML-KEM-768",
      token: "mlkem768", families: {akfMlKem}),
    akaFrodo976Aes: AmeAlgoInfo[AmeKemFamily](name: "FrodoKEM-976-AES",
      token: "frodo976", families: {akfFrodo}),
    akaHqc3: AmeAlgoInfo[AmeKemFamily](name: "HQC-3",
      token: "hqc3", families: {akfHqc}),
    akaLightSaber: AmeAlgoInfo[AmeKemFamily](name: "LightSaber",
      token: "lightsaber", families: {akfSaber}),
    akaNtruHps2048509: AmeAlgoInfo[AmeKemFamily](name: "NTRU-HPS-2048-509",
      token: "ntru509", families: {akfNtru}),
    akaFrodo640Aes: AmeAlgoInfo[AmeKemFamily](name: "FrodoKEM-640-AES",
      token: "frodo640", families: {akfFrodo}),
    akaHqc1: AmeAlgoInfo[AmeKemFamily](name: "HQC-1",
      token: "hqc1", families: {akfHqc}),
    akaX25519: AmeAlgoInfo[AmeKemFamily](name: "X25519",
      token: "x25519", families: {akfX25519}),
    akaNtruHps40961229: AmeAlgoInfo[AmeKemFamily](name: "NTRU-HPS-4096-1229",
      token: "ntru1229", families: {akfNtru}),
    akaMlKem2048: AmeAlgoInfo[AmeKemFamily](name: "ML-KEM-2048",
      token: "mlkem2048", families: {akfMlKem}),
    akaMlKem4096: AmeAlgoInfo[AmeKemFamily](name: "ML-KEM-4096",
      token: "mlkem4096", families: {akfMlKem}),
    akaSaber8: AmeAlgoInfo[AmeKemFamily](name: "Saber-8",
      token: "saber8", families: {akfSaber}),
    akaSaber16: AmeAlgoInfo[AmeKemFamily](name: "Saber-16",
      token: "saber16", families: {akfSaber}),
    akaFrodo2688Aes: AmeAlgoInfo[AmeKemFamily](name: "FrodoKEM-2688-AES",
      token: "frodo2688", families: {akfFrodo}),
    akaFrodo5376Aes: AmeAlgoInfo[AmeKemFamily](name: "FrodoKEM-5376-AES",
      token: "frodo5376", families: {akfFrodo}),
    akaFrodo2688Shake: AmeAlgoInfo[AmeKemFamily](name: "FrodoKEM-2688-SHAKE",
      token: "frodo2688shake", families: {akfFrodo}),
    akaFrodo5376Shake: AmeAlgoInfo[AmeKemFamily](name: "FrodoKEM-5376-SHAKE",
      token: "frodo5376shake", families: {akfFrodo}),
    akaFrodo2688S512Aes: AmeAlgoInfo[AmeKemFamily](name: "FrodoKEM-2688-S512-AES",
      token: "frodo2688s512", families: {akfFrodo}),
    akaFrodo5376S512Aes: AmeAlgoInfo[AmeKemFamily](name: "FrodoKEM-5376-S512-AES",
      token: "frodo5376s512", families: {akfFrodo}),
    akaFrodo2688S512Shake: AmeAlgoInfo[AmeKemFamily](name: "FrodoKEM-2688-S512-SHAKE",
      token: "frodo2688s512shake", families: {akfFrodo}),
    akaFrodo5376S512Shake: AmeAlgoInfo[AmeKemFamily](name: "FrodoKEM-5376-S512-SHAKE",
      token: "frodo5376s512shake", families: {akfFrodo})]
    ## One row per KEM slot (algo_info.nim, Def. 1). Each slot has ONE family.

const
  ameKemSlotsStrongestFirst*: array[28, AmeKemAlgorithm] = [
    akaFireSaber, akaSaber, akaLightSaber, akaSaber16, akaSaber8,
    akaMlKem1024, akaMlKem768, akaMlKem4096, akaMlKem2048,
    akaNtruHps4096821, akaNtruHps2048677, akaNtruHps2048509, akaNtruHps40961229,
    akaFrodo1344Aes, akaFrodo976Aes, akaFrodo640Aes,
    akaFrodo5376S512Aes, akaFrodo2688S512Aes, akaFrodo5376S512Shake, akaFrodo2688S512Shake,
    akaFrodo5376Aes, akaFrodo2688Aes, akaFrodo5376Shake, akaFrodo2688Shake,
    akaHqc5, akaHqc3, akaHqc1,
    akaX25519]
    ## Every slot, grouped by family. Standard parameter sets stand first
    ## (strongest first) so full builds keep FireSaber + X25519 as their
    ## default; larger sets follow so a build naming only a larger slot still
    ## finds a runnable default.


proc ameKemName*(a: AmeKemAlgorithm): string {.role: parser, inline.} =
  ## a: one KEM slot. Its name for a person: "ML-KEM-1024".
  result = ameKemInfo[a].name

proc ameKemToken*(a: AmeKemAlgorithm): string {.role: parser, inline.} =
  ## a: one KEM slot. Its word in -d:bifrostKems: "mlkem1024".
  result = ameKemInfo[a].token

proc ameKemFamily*(a: AmeKemAlgorithm): AmeKemFamily {.role: parser.} =
  ## a: one KEM slot. Its one family.
  for f in ameKemInfo[a].families:
    return f

proc parseAmeKemSlots*(s: string): set[AmeKemAlgorithm] {.role: parser.} =
  ## s: the value of -d:bifrostKems. The slots it builds (algo_info.nim).
  result = parseAmeSlots(s, ameKemInfo, ameKemFamilyNames, "bifrostKems")
