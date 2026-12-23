## -------------------------------------------------------------------------
## Enrollment CLI <- the operator admits public keys into a group roster
## -------------------------------------------------------------------------
##
## Run from the repo root:
##   nim c -r src/clients/cli/enrollment.nim <command> ...
##
##   init <file> [name]        make a roster + a fresh enroller; the enroller's
##                             secret half goes to <file>.key (protect it)
##   add <file> <key-id>       admit a public key by hand (32 hex characters)
##   list <file>               show the enroller and both key lists
##   remove <file> <key-id>    take a hand-added key back out
##
## This is an operator tool, not one of the multi-device test clients. It is
## the only part of enrollment that touches a disk: the protocol module itself
## stays bytes-in, bytes-out. The roster file is the binary roster codec.

import std/[os, strutils]

import ../../protocols/types
import ../../protocols/byte_codec
import ../../protocols/ame/types
import ../../protocols/ame/level3/handshake_identity
import ../../protocols/enrollment
import runePragmas

proc printUsage() {.role: actor, tag: "enrollment|cli".} =
  ## The help text, one line at a time.
  echo "enrollment - the operator admits public keys into a group roster"
  echo "  init FILE [NAME]   make a roster and a fresh enroller; the secret"
  echo "                     half goes to FILE.key (protect it)"
  echo "  add FILE KEYID     admit a public key by hand (32 hex characters)"
  echo "  list FILE          show the enroller and both key lists"
  echo "  remove FILE KEYID  take a hand-added key back out"

proc fileBytes(path: string): Answer[ByteSeq] {.
    role: dataFetcher, tag: "enrollment|cli".} =
  ## path: the file to read, as bytes. ok=false when it cannot be read.
  var
    s: string = ""
  if not fileExists(path):
    return failed("no such file: " & path)
  try:
    s = readFile(path)
  except CatchableError as e:
    return failed("cannot read " & path & ": " & e.msg)
  result = answer(stringToBytes(s))

proc writeFileBytes(path: string, B: ByteSeq): Outcome {.
    role: dataWriter, tag: "enrollment|cli".} =
  ## path/B: where to write, and the bytes. ok=false when it cannot be written.
  try:
    writeFile(path, bytesToString(B))
  except CatchableError as e:
    return failed("cannot write " & path & ": " & e.msg)
  result = succeeded()

proc loadRoster(path: string): Answer[GroupRoster] {.
    role: orchestrator, tag: "enrollment|cli".} =
  ## path: read and decode the roster file.
  var
    got: ByteSeq = default(ByteSeq)
  got = fileBytes(path).orReturn
  result = decodeGroupRoster(got)

proc cmdInit(file, name: string): Outcome {.
    role: orchestrator, tag: "enrollment|cli".} =
  ## file/name: make a roster with a fresh enroller; keep the secret apart.
  var
    enroller: AmeAuthorityKey = initAmeAuthorityKey(name)
    R: GroupRoster = initGroupRoster(initAmeAuthorityRoot(enroller))
  if fileExists(file):
    return failed("refusing to overwrite " & file)
  if fileExists(file & ".key"):
    return failed("refusing to overwrite " & file & ".key")
  writeFileBytes(file, encodeGroupRoster(R)).orReturn
  writeFileBytes(file & ".key", encodeGroupEnroller(enroller)).orReturn
  echo "created roster ", file, " and enroller secret ", file, ".key"
  echo "enroller key id: ", ameIdentityKeyId(enroller.signingKeys)
  echo "protect ", file, ".key: whoever holds it can enroll keys"
  result = succeeded()

proc cmdAdd(file, keyId: string): Outcome {.
    role: orchestrator, tag: "enrollment|cli".} =
  ## file/keyId: admit this public key by hand, then save the roster.
  var
    got: GroupRoster = default(GroupRoster)
  got = loadRoster(file).orReturn
  addRosterKey(got, keyId).orReturn
  writeFileBytes(file, encodeGroupRoster(got)).orReturn
  echo "added ", keyId
  result = succeeded()

proc cmdList(file: string): Outcome {.
    role: orchestrator, tag: "enrollment|cli".} =
  ## file: show the enroller and both key lists.
  var
    got: GroupRoster = default(GroupRoster)
    i: int = 0
  got = loadRoster(file).orReturn
  echo "enroller:   ", got.enroller.authority
  echo "predefined: ", got.predefined.len
  while i < got.predefined.len:
    echo "  ", got.predefined[i]
    i = i + 1
  echo "added:      ", got.added.len
  i = 0
  while i < got.added.len:
    echo "  ", got.added[i]
    i = i + 1
  result = succeeded()

proc cmdRemove(file, keyId: string): Outcome {.
    role: orchestrator, tag: "enrollment|cli".} =
  ## file/keyId: take this hand-added key back out, then save the roster.
  var
    got: GroupRoster = default(GroupRoster)
  got = loadRoster(file).orReturn
  removeRosterKey(got, keyId).orReturn
  writeFileBytes(file, encodeGroupRoster(got)).orReturn
  echo "removed ", keyId
  result = succeeded()

proc run(args: openArray[string]): Outcome {.
    role: orchestrator, tag: "enrollment|cli".} =
  ## args: the command line after the program name.
  if args.len == 0:
    printUsage()
    return failed("no command given")
  case args[0]
  of "init":
    if args.len == 2:
      return cmdInit(args[1], "enroller")
    if args.len == 3:
      return cmdInit(args[1], args[2])
    return failed("usage: init FILE [NAME]")
  of "add":
    if args.len != 3:
      return failed("usage: add FILE KEYID")
    return cmdAdd(args[1], args[2])
  of "list":
    if args.len != 2:
      return failed("usage: list FILE")
    return cmdList(args[1])
  of "remove":
    if args.len != 3:
      return failed("usage: remove FILE KEYID")
    return cmdRemove(args[1], args[2])
  else:
    printUsage()
    return failed("unknown command: " & args[0])

proc main(): int {.role: orchestrator, tag: "enrollment|cli".} =
  var
    args: seq[string] = @[]
    i: int = 1
    got: Outcome = (false, "")
  while i <= paramCount():
    args.add(paramStr(i))
    i = i + 1
  got = run(args)
  if not got.ok:
    echo "error: ", got.err
    return 1
  result = 0

when isMainModule:
  quit(main())