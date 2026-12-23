## -------------------------------------------------------------------------
## AME KEM Types <- key material shapes, family grouping, and the build set
## -------------------------------------------------------------------------
##
## AME names fifteen exact KEM slots on the wire. Those fifteen names come
## from only six implementations ("families"), and an implementation is what
## costs code space:
##
##   family      AME slots it serves
##   ---------   -------------------------------------------------
##   x25519      X25519
##   mlkem       ML-KEM-1024, ML-KEM-768
##   saber       FireSaber, Saber, LightSaber
##   ntru        NTRU-HPS-4096-821, -2048-677, -2048-509
##   frodo       FrodoKEM-1344-AES, -976-AES, -640-AES
##   hqc         HQC-5, HQC-3, HQC-1   (Classic McEliece until 2026-10-16)
##
## A build selects slots: a family word (`saber`) takes all of a family's
## slots, a slot word (`lightsaber`) exactly one. What is COMPILED is the
## families of the chosen slots; what may RUN is only the chosen slots, and
## a slot left out is refused like a missing family. Where a family's
## buffers grow with its largest slot (Saber), picking the small slot also
## shrinks the build: config.nims sets Tyr's -d:saberMaxRank from it.
## This file holds the grouping plus the two material shapes, and
## deliberately imports no implementation.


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
      token: "x25519", families: {akfX25519})]
    ## One row per KEM slot (algo_info.nim, Def. 1). Each slot has ONE family.

const
  ameKemSlotsStrongestFirst*: array[15, AmeKemAlgorithm] = [
    akaFireSaber, akaSaber, akaLightSaber,
    akaMlKem1024, akaMlKem768,
    akaNtruHps4096821, akaNtruHps2048677, akaNtruHps2048509,
    akaFrodo1344Aes, akaFrodo976Aes, akaFrodo640Aes,
    akaHqc5, akaHqc3, akaHqc1,
    akaX25519]
    ## Every slot, grouped by family, strongest parameter set first. AME
    ## walks this when it has to pick a slot of a family for itself.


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
