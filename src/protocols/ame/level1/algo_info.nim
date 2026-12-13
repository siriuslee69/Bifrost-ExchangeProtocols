## ---------------------------------------------------------------------
## algo_info <- one row of facts per algorithm, read the same way for every family
## ---------------------------------------------------------------------
##
## Def. 1 (info row): what a person and a build flag call one algorithm,
##   and which families it needs built.
##
##   akaMlKem1024   name "ML-KEM-1024"   token "mlkem1024"   families {mlkem}
##   asaEd25519Falcon512Hybrid           token "ed25519falcon512"
##                                       families {ed25519, falcon}
##
## A family table (kems/types, sigs/types) is one `const` array of rows. The
## routines below read any of them, so the KEM and the signature families
## are parsed by the same code.
##
## How a build flag is read (`-d:bifrostKems=saber,x25519`):
##
##   word is a family name  ->  every slot whose families were all named
##   word is a slot token   ->  that slot
##   anything else          ->  refused, with the words that would work

import std/strutils

import runePragmas

type
  AmeAlgoInfo*[F: enum] {.role: configurator.} = object
    ## name: shown to a person. token: written in a build flag.
    ## families: the families this slot needs built.
    name*: string
    token*: string
    families*: set[F]

proc familiesOf*[E: enum, F: enum](S: set[E],
    info: array[E, AmeAlgoInfo[F]]): set[F] {.role: parser.} =
  ## S: slots. The families they need, all together.
  for a in S:
    result = result + info[a].families

proc slotsNamed[E: enum, F: enum](t: string, info: array[E, AmeAlgoInfo[F]]): set[E] {.
    role: parser.} =
  ## t: one word of a build flag. The slots whose token it is.
  for a in E:
    if info[a].token == t:
      result.incl(a)

proc familiesNamed[F: enum](t: string, names: array[F, string]): set[F] {.
    role: parser.} =
  ## t: one word of a build flag. The families it names.
  for f in F:
    if names[f] == t:
      result.incl(f)

proc wordsHelp[E: enum, F: enum](info: array[E, AmeAlgoInfo[F]],
    familyNames: array[F, string]): string {.role: helper.} =
  ## The words a build flag accepts, for a refusal.
  var
    fam: seq[string] = @[]
    tok: seq[string] = @[]
  for f in F:
    fam.add(familyNames[f])
  for a in E:
    tok.add(info[a].token)
  result = "a family: " & fam.join(" ") & ", or one slot: " & tok.join(" ") &
    "; or omit the flag for all"

proc parseAmeSlots*[E: enum, F: enum](s: string,
    info: array[E, AmeAlgoInfo[F]], familyNames: array[F, string],
    flag: string): set[E] {.role: parser.} =
  ## s: a build flag's value. info/familyNames: one family table.
  ## flag: its name, for a refusal. An empty value means every slot.
  var
    t: string = ""
    slots: set[E] = {}
    named: set[F] = {}
    families: set[F] = {}
  if s.strip().len == 0:
    return {low(E) .. high(E)}
  for raw in s.split(','):
    t = raw.strip().toLowerAscii()
    slots = slotsNamed(t, info)
    named = familiesNamed(t, familyNames)
    result = result + slots
    families = families + named
    if slots == {} and named == {}:
      raise newException(ValueError, "unknown -d:" & flag & " entry '" & t &
        "' (" & wordsHelp(info, familyNames) & ")")
  for a in E:
    if info[a].families <= families:
      result.incl(a)
