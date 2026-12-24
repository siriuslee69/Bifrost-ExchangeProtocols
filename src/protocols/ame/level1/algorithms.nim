## -------------------------------------------------------------------------
## AME Algorithms <- the KEM registry, and which of it this build carries
## -------------------------------------------------------------------------
##
## Usable straight away, no flag required
## --------------------------------------
##
##     import protocols/ame
##
##     var kp = ameKemKeypair(akaMlKem768)
##
## With no flag every family is compiled, exactly as before. Then, for a
## small target, add one flag and change nothing in your source:
##
##     nim c -d:bifrostKems=mlkem,x25519 firmware.nim
##
## Now only ML-KEM and X25519 exist. The same call keeps working; asking for
## a family this build left out fails, and says which flag to change.
##
##   -d:bifrostKems=<list>      compiles              example call
##   -----------------------    -------------------   ---------------------
##   (omitted)                  every family          any slot
##   x25519                     X25519                ameKemKeypair(akaX25519)
##   mlkem                      ML-KEM                 ameKemKeypair(akaMlKem768)
##   saber                      Saber                 ameKemKeypair(akaSaber)
##   ntru                       NTRU                  ameKemKeypair(akaNtruHps2048509)
##   frodo                      FrodoKEM              ameKemKeypair(akaFrodo640Aes)
##   hqc                        HQC                   ameKemKeypair(akaHqc1)
##   mlkem,x25519               both of those         either of the two above
##
## Two call shapes, one name
## -------------------------
## The same three procs answer to a constant and to a value:
##
##   ameKemKeypair(akaMlKem768)  <- constant. The compiler picks the family
##                                  while compiling, emits no branch at all,
##                                  and refuses to compile if this build
##                                  left ML-KEM out.
##
##   ameKemKeypair(a)            <- a value read from the wire. One `case`
##                                  decides at run time, and an excluded
##                                  family raises instead of running.
##
## Nothing has to be written twice: the compiler prefers the constant form
## whenever the argument is one, so ordinary code keeps calling one name.
##
## Why the flag, and not a setting in your code
## --------------------------------------------
## Nim resolves every `import` before any of your code exists. A `case` or
## `when` written inside a proc runs long after the imports were read, so it
## cannot un-import anything. What enters the build is therefore a build-time
## decision by nature. This keeps that decision to one flag, and makes the
## no-flag case behave like the full library.

import ../../types
import ../types
import ./kems/types as kem_types
import ./preset_layout
import runePragmas

export kem_types

proc kemSlotListName(S: set[AmeKemAlgorithm]): string {.compileTime,
    role: helper.} =
  ## S: slots -> "mlkem768, x25519" for the build message.
  for a in S:
    result.add((if result.len > 0: ", " else: "") & ameKemToken(a))

const
  bifrostKems* {.strdefine.}: string = ""
    ## Comma-separated KEM words: a family (all its slots) or one slot.
    ## Empty (the default) is every slot. Full list: configs/default.toml.
  kemsAddedByPreset = presetKemSlotSet - parseAmeKemSlots(bifrostKems)
    ## Slots the preset's pinned layout needs that the flag left out.
  ameKemSlotsBuilt* = parseAmeKemSlots(bifrostKems) + presetKemSlotSet
    ## The exact slots this build may run: the flag, plus whatever the
    ## pinned layout names (see preset_layout.nim).
  ameKemsBuilt* = familiesOf(ameKemSlotsBuilt, ameKemInfo)
    ## The families that serve them -- what is actually compiled.

when kemsAddedByPreset != {} and defined(bifrostStrictConfig):
  {.error: presetAddedMessage("bifrostKems",
    kemSlotListName(kemsAddedByPreset)).}
elif kemsAddedByPreset != {}:
  {.warning: presetAddedMessage("bifrostKems",
    kemSlotListName(kemsAddedByPreset)).}

when akfX25519 in ameKemsBuilt:
  import ./kems/x25519 as ame_x25519
  export ame_x25519
when akfMlKem in ameKemsBuilt:
  import ./kems/mlkem as ame_mlkem
  export ame_mlkem
when akfSaber in ameKemsBuilt:
  import ./kems/saber as ame_saber
  export ame_saber
when akfNtru in ameKemsBuilt:
  import ./kems/ntru as ame_ntru
  export ame_ntru
when akfFrodo in ameKemsBuilt:
  import ./kems/frodo as ame_frodo
  export ame_frodo
when akfHqc in ameKemsBuilt:
  import ./kems/hqc as ame_hqc
  export ame_hqc

proc raiseExcludedKem(a: AmeKemAlgorithm) {.role: helper, noreturn.} =
  ## a: slot this build cannot run -- left out of -d:bifrostKems, or larger
  ## than an explicitly given -d:saberMaxRank / -d:mlkemMaxK.
  if a in ameKemSlotsBuilt:
    var flagName: string = (if ameKemFamily(a) == akfMlKem: "-d:mlkemMaxK" else: "-d:saberMaxRank")
    raise newException(ValueError, "AME KEM " & ameKemName(a) &
      " is larger than this build's " & flagName & "; raise it or omit it")
  raise newException(ValueError, "AME KEM " & ameKemName(a) &
    " is not in this build; add '" & ameKemToken(a) & "' (or its family '" &
    ameKemFamilyNames[ameKemFamily(a)] & "') to -d:bifrostKems, or omit " &
    "the flag to build every slot")

proc ameKemBuilt*(a: AmeKemAlgorithm): bool {.role: parser.} =
  ## a: exact KEM slot. True when this build may run it, so a peer's
  ## proposal can be refused before any key material is touched.
  result = a in ameKemSlotsBuilt
  when akfSaber in ameKemsBuilt:
    if result and ameKemFamily(a) == akfSaber:
      result = saberSlotBuilt(a)
  when akfMlKem in ameKemsBuilt:
    if result and ameKemFamily(a) == akfMlKem:
      result = mlkemSlotBuilt(a)

proc requireAmeKemBuilt*(a: AmeKemAlgorithm) {.role: parser.} =
  ## a: exact KEM slot rejected unless this build may run it.
  if not ameKemBuilt(a):
    raiseExcludedKem(a)

proc builtDefaultSlot(f: AmeKemFamily): AmeKemAlgorithm {.role: configurator.} =
  ## f: a family this build carries -> its strongest slot the build may run.
  for a in ameKemSlotsStrongestFirst:
    if ameKemFamily(a) == f and ameKemBuilt(a):
      return a
  raise newException(ValueError, "AME builds no runnable slot of " &
    ameKemFamilyNames[f])

const
  ameKemPqPreference: array[5, AmeKemFamily] = [
    akfSaber, akfMlKem, akfNtru, akfFrodo, akfHqc]
    ## Order AME walks when it has to pick a post-quantum family unaided.

proc defaultAmeKemSlots*(): seq[AmeKemAlgorithm] {.role: configurator.} =
  ## The KEM slots AME uses when nothing else is configured: the first
  ## post-quantum family this build carries, then X25519 if it is present.
  ##
  ## A build with everything gives FireSaber + X25519, which is what the
  ## defaults have always been. A build that dropped Saber gives its next
  ## post-quantum family instead, so process defaults stay usable rather
  ## than naming a KEM the binary cannot run. The flag guarantees at least
  ## one family, so this is never empty.
  var i: int = 0
  while i < ameKemPqPreference.len:
    if ameKemPqPreference[i] in ameKemsBuilt:
      result.add(builtDefaultSlot(ameKemPqPreference[i]))
      break
    i = i + 1
  if akfX25519 in ameKemsBuilt:
    result.add(akaX25519)

## ╭⟢ keypair

proc ameKemKeypair*(a: AmeKemAlgorithm): AmeKeypair {.role: truthBuilder.} =
  ## a: exact KEM slot, named by a value only known while running.
  requireAmeKemBuilt(a)
  case ameKemFamily(a)
  of akfX25519:
    when akfX25519 in ameKemsBuilt: result = x25519AmeKeypair(a)
    else: raiseExcludedKem(a)
  of akfMlKem:
    when akfMlKem in ameKemsBuilt: result = mlkemAmeKeypair(a)
    else: raiseExcludedKem(a)
  of akfSaber:
    when akfSaber in ameKemsBuilt: result = saberAmeKeypair(a)
    else: raiseExcludedKem(a)
  of akfNtru:
    when akfNtru in ameKemsBuilt: result = ntruAmeKeypair(a)
    else: raiseExcludedKem(a)
  of akfFrodo:
    when akfFrodo in ameKemsBuilt: result = frodoAmeKeypair(a)
    else: raiseExcludedKem(a)
  of akfHqc:
    when akfHqc in ameKemsBuilt: result = hqcAmeKeypair(a)
    else: raiseExcludedKem(a)

proc ameKemKeypair*(a: static AmeKemAlgorithm): AmeKeypair {.role: truthBuilder.} =
  ## a: exact KEM slot, named by a constant, so the family is settled while
  ## compiling and no branch survives into the binary.
  when not ameKemBuilt(a):
    {.error: excludedKemMessage(a).}
  elif ameKemFamily(a) == akfX25519: result = x25519AmeKeypair(a)
  elif ameKemFamily(a) == akfMlKem: result = mlkemAmeKeypair(a)
  elif ameKemFamily(a) == akfSaber: result = saberAmeKeypair(a)
  elif ameKemFamily(a) == akfNtru: result = ntruAmeKeypair(a)
  elif ameKemFamily(a) == akfFrodo: result = frodoAmeKeypair(a)
  else: result = hqcAmeKeypair(a)

## ╭⟢ seal (encapsulate)

proc sealAmeKem*(a: AmeKemAlgorithm,
    publicKey: openArray[byte]): AmeKemCipher {.role: encryptor.} =
  ## a/publicKey: exact slot named at run time, and the receiver public key.
  requireAmeKemBuilt(a)
  case ameKemFamily(a)
  of akfX25519:
    when akfX25519 in ameKemsBuilt: result = x25519AmeSeal(a, publicKey)
    else: raiseExcludedKem(a)
  of akfMlKem:
    when akfMlKem in ameKemsBuilt: result = mlkemAmeSeal(a, publicKey)
    else: raiseExcludedKem(a)
  of akfSaber:
    when akfSaber in ameKemsBuilt: result = saberAmeSeal(a, publicKey)
    else: raiseExcludedKem(a)
  of akfNtru:
    when akfNtru in ameKemsBuilt: result = ntruAmeSeal(a, publicKey)
    else: raiseExcludedKem(a)
  of akfFrodo:
    when akfFrodo in ameKemsBuilt: result = frodoAmeSeal(a, publicKey)
    else: raiseExcludedKem(a)
  of akfHqc:
    when akfHqc in ameKemsBuilt: result = hqcAmeSeal(a, publicKey)
    else: raiseExcludedKem(a)

proc sealAmeKem*(a: static AmeKemAlgorithm,
    publicKey: openArray[byte]): AmeKemCipher {.role: encryptor.} =
  ## a/publicKey: exact slot named by a constant, and the receiver public key.
  when not ameKemBuilt(a):
    {.error: excludedKemMessage(a).}
  elif ameKemFamily(a) == akfX25519: result = x25519AmeSeal(a, publicKey)
  elif ameKemFamily(a) == akfMlKem: result = mlkemAmeSeal(a, publicKey)
  elif ameKemFamily(a) == akfSaber: result = saberAmeSeal(a, publicKey)
  elif ameKemFamily(a) == akfNtru: result = ntruAmeSeal(a, publicKey)
  elif ameKemFamily(a) == akfFrodo: result = frodoAmeSeal(a, publicKey)
  else: result = hqcAmeSeal(a, publicKey)

## ╭⟢ open (decapsulate)

proc openAmeKem*(a: AmeKemAlgorithm, env: AmeKemCipher,
    secretKey: openArray[byte]): ByteSeq {.role: decryptor.} =
  ## a/env/secretKey: exact slot named at run time, envelope, and our secret.
  requireAmeKemBuilt(a)
  case ameKemFamily(a)
  of akfX25519:
    when akfX25519 in ameKemsBuilt: result = x25519AmeOpen(a, env, secretKey)
    else: raiseExcludedKem(a)
  of akfMlKem:
    when akfMlKem in ameKemsBuilt: result = mlkemAmeOpen(a, env, secretKey)
    else: raiseExcludedKem(a)
  of akfSaber:
    when akfSaber in ameKemsBuilt: result = saberAmeOpen(a, env, secretKey)
    else: raiseExcludedKem(a)
  of akfNtru:
    when akfNtru in ameKemsBuilt: result = ntruAmeOpen(a, env, secretKey)
    else: raiseExcludedKem(a)
  of akfFrodo:
    when akfFrodo in ameKemsBuilt: result = frodoAmeOpen(a, env, secretKey)
    else: raiseExcludedKem(a)
  of akfHqc:
    when akfHqc in ameKemsBuilt: result = hqcAmeOpen(a, env, secretKey)
    else: raiseExcludedKem(a)

proc openAmeKem*(a: static AmeKemAlgorithm, env: AmeKemCipher,
    secretKey: openArray[byte]): ByteSeq {.role: decryptor.} =
  ## a/env/secretKey: exact slot named by a constant, envelope, and our secret.
  when not ameKemBuilt(a):
    {.error: excludedKemMessage(a).}
  elif ameKemFamily(a) == akfX25519: result = x25519AmeOpen(a, env, secretKey)
  elif ameKemFamily(a) == akfMlKem: result = mlkemAmeOpen(a, env, secretKey)
  elif ameKemFamily(a) == akfSaber: result = saberAmeOpen(a, env, secretKey)
  elif ameKemFamily(a) == akfNtru: result = ntruAmeOpen(a, env, secretKey)
  elif ameKemFamily(a) == akfFrodo: result = frodoAmeOpen(a, env, secretKey)
  else: result = hqcAmeOpen(a, env, secretKey)
