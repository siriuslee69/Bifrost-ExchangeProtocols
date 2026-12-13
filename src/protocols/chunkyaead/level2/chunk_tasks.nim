## ==================================================================
## | chunk_tasks.nim  <-  one chunk of a file, and many of them      |
## |----------------------------------------------------------------|
## | A task is everything one chunk needs, so a worker thread takes  |
## | one, does it, and asks nobody anything:                         |
## |                                                                 |
## |   seq[ChunkTask] --> runTasks(tasks, threads, encryptChunkTask) |
## |                          |                                      |
## |                          v  each task gets `ok` or `err`        |
## |                      ensureTasksOk  raises the first failure    |
## |                                                                 |
## |   encryptChunkTask   plain bytes  -> header | cipher bytes | tag |
## |   decryptChunkTask   the same file -> plain bytes, tag checked   |
## |   hashChunkTask      plain bytes  -> `hashs`                     |
## ==================================================================

import std/os
when compileOption("threads"):
  import std/locks

import ../../byte_codec
import ../level0/types
import ../level1/nonce_ops
import ../level1/chunk_crypto_ops
import ../level1/header_ops
import tyr/hashes/blake3
import tyr/ciphers/gimli_sponge
import runePragmas

const
  chunkHashLen* = 32

type
  TaskWork* = proc (t: var ChunkTask) {.nimcall, gcsafe.}
    ## What is done with one task.

when compileOption("threads") and (defined(gcOrc) or defined(gcArc)):
  const chunkyThreaded = true
    ## Chunk tasks run on worker threads only under ORC/ARC, where a task's
    ## strings and seqs can cross threads safely.
  type
    TaskCtx = object
      ## Shared by every worker of one run: the tasks, the next index to
      ## take, the lock guarding it, and the routine that does one task.
      ts: ptr seq[ChunkTask]
      l: ptr Lock
      n: ptr int
      work: TaskWork
else:
  const chunkyThreaded = false

## ╭⟢ moving bytes: every read and write is all-or-error

proc writeChunkHeader(f: var File, bs: var array[chunkHeaderLen, uint8]) {.
    role: dataWriter, tag: "chunkyAead|codecBoundary|write".} =
  ## f/bs: the encoded header, written whole. The same bytes go into the
  ## tag, so what is written is what is covered.
  var
    wrote: int = 0
  wrote = f.writeBuffer(addr bs[0], bs.len)
  if wrote != bs.len:
    raise newException(IOError, "failed to write chunk header")

proc buildHeader(i: uint64, l: int64, ns: array[24, uint8],
    a: ChunkyAlgo, t: uint16, isFinal: bool): ChunkHeader {.
    role: truthBuilder, tag: "chunkyAead|codecBoundary".} =
  var h: ChunkHeader = default(ChunkHeader)
  h.magic = chunkyMagic
  h.version = chunkyVersion
  h.algo = a
  h.tagLen = t
  h.chunkIndex = i
  h.plainLen = uint64(l)
  h.nonce = ns
  if isFinal:
    h.flags = chunkFlagFinal
  result = h

proc takeLen(remaining: int64, bufferBytes: int): int {.inline, role: math,
    tag: "chunkyAead".} =
  ## remaining/bufferBytes: bytes still to move, and the buffer size ->
  ## how many to move this round.
  result = bufferBytes
  if remaining < int64(result):
    result = int(remaining)

proc readExactly(f: var File, buf: var seq[uint8], n: int, what: string) {.
    role: dataFetcher, tag: "chunkyAead|read".} =
  ## f/buf/n/what: read exactly `n` bytes into `buf`, or raise naming `what`.
  if n > 0 and f.readBuffer(addr buf[0], n) != n:
    raise newException(IOError, "failed to read " & what)

proc writeExactly*(f: var File, buf: var seq[uint8], n: int, what: string) {.
    role: dataWriter, tag: "chunkyAead|write".} =
  ## f/buf/n/what: write the first `n` bytes of `buf`, or raise naming `what`.
  if n > 0 and f.writeBuffer(addr buf[0], n) != n:
    raise newException(IOError, "failed to write " & what)

proc encryptChunkBody(t: ChunkTask, st: var ChunkCryptoState,
    fIn, fOut: var File) {.role: encryptor, tag: "chunkyAead|cryptoBoundary".} =
  ## t/st/fIn/fOut: stream the chunk's plaintext through the ciphers, then
  ## write its tag.
  var
    buf: seq[uint8] = newSeq[uint8](t.bufferBytes)
    tag: seq[uint8] = newSeq[uint8](int(t.tagLen))
    remaining: int64 = t.chunkLen
    take: int = 0
  while remaining > 0:
    take = takeLen(remaining, t.bufferBytes)
    readExactly(fIn, buf, take, "input chunk bytes")
    encryptChunkBuffer(st, buf.toOpenArray(0, take - 1))
    writeExactly(fOut, buf, take, "chunk ciphertext")
    remaining = remaining - int64(take)
  if tag.len > 0:
    finalizeChunkTag(st, tag)
  writeExactly(fOut, tag, tag.len, "chunk tag")

proc encryptChunkTask*(t: var ChunkTask) {.role: orchestrator,
    tag: "chunkyAead|cryptoBoundary|write".} =
  ## t: one chunk to encrypt; `ok`/`err` say how it went.
  var
    fIn: File = nil
    fOut: File = nil
    ns: array[24, uint8] = default(array[24, uint8])
    hdr: array[chunkHeaderLen, uint8] = default(array[chunkHeaderLen, uint8])
    st: ChunkCryptoState = default(ChunkCryptoState)
  t.ok = false
  t.err = ""
  if t.chunkLen < 0:
    t.err = "invalid chunk length"
    return
  if not open(fIn, t.inputPath, fmRead):
    t.err = "failed to open input chunk source"
    return
  if not open(fOut, t.outputPath, fmWrite):
    close(fIn)
    t.err = "failed to open output chunk file"
    return
  try:
    setFilePos(fIn, t.chunkOffset)
    ns = deriveChunkNonce(t.baseNonce, t.chunkIndex)
    hdr = encodeHeader(buildHeader(t.chunkIndex, t.chunkLen, ns, t.algo,
      t.tagLen, t.isFinal))
    writeChunkHeader(fOut, hdr)
    initChunkCryptoState(st, t.algo, t.keyXs, t.keyAs, t.keyGs, ns,
      t.bufferBytes, hdr)
    encryptChunkBody(t, st, fIn, fOut)
    t.ok = true
  except CatchableError as e:
    t.err = e.msg
  finally:
    close(fIn)
    close(fOut)

proc readChunkHeader(f: var File): array[chunkHeaderLen, uint8] {.
    role: dataFetcher, tag: "chunkyAead|codecBoundary|read".} =
  ## f: the chunk file. The raw header bytes come back, because the tag
  ## covers exactly these bytes.
  var
    bs: array[chunkHeaderLen, uint8] = default(array[chunkHeaderLen, uint8])
    readBytes: int = 0
  readBytes = f.readBuffer(addr bs[0], bs.len)
  if readBytes != bs.len:
    raise newException(IOError, "failed to read chunk header")
  result = bs

proc requireChunkHeader(h: ChunkHeader, t: ChunkTask) {.role: parser,
    tag: "chunkyAead|validation".} =
  ## h/t: refuses a header that is not the one the CALLER expects. The header
  ## is a claim made by whoever holds the file; every value that decides what
  ## is read (length, tag size, algorithm, last or not) comes from `t`.
  if h.magic != chunkyMagic:
    raise newException(ValueError, "invalid chunk magic")
  if h.version != chunkyVersion:
    raise newException(ValueError, "unsupported chunk version " & $h.version &
      ": this release reads version " & $chunkyVersion &
      "; a file of the older format must be encrypted again")
  if h.algo != t.algo:
    raise newException(ValueError, "chunk algorithm mismatch")
  if h.tagLen != t.tagLen:
    raise newException(ValueError, "chunk tag length mismatch")
  if h.chunkIndex != t.chunkIndex:
    raise newException(ValueError, "chunk index mismatch")
  if h.plainLen != uint64(t.chunkLen):
    raise newException(ValueError, "chunk length mismatch")
  if h.nonce != deriveChunkNonce(t.baseNonce, t.chunkIndex):
    raise newException(ValueError, "chunk nonce mismatch")
  if (h.flags and not chunkFlagFinal) != 0'u8:
    raise newException(ValueError, "unknown chunk flags")
  if ((h.flags and chunkFlagFinal) != 0'u8) != t.isFinal:
    raise newException(ValueError, "chunk is " &
      (if t.isFinal: "not marked as the last one" else: "marked as the last one") &
      ": the file was cut or its list of chunks was changed")

proc decryptChunkBody(t: ChunkTask, h: ChunkHeader,
    st: var ChunkCryptoState, fIn, fOut: var File) {.role: decryptor,
    tag: "chunkyAead|cryptoBoundary".} =
  ## t/h/st/fIn/fOut: stream the ciphertext back to plaintext, then check
  ## the tag. A mismatch raises; the caller removes the half-written output.
  var
    buf: seq[uint8] = newSeq[uint8](t.bufferBytes)
    expected: seq[uint8] = newSeq[uint8](int(h.tagLen))
    actual: seq[uint8] = newSeq[uint8](int(h.tagLen))
    remaining: int64 = int64(h.plainLen)
    take: int = 0
  while remaining > 0:
    take = takeLen(remaining, t.bufferBytes)
    readExactly(fIn, buf, take, "chunk ciphertext")
    decryptChunkBuffer(st, buf.toOpenArray(0, take - 1))
    writeExactly(fOut, buf, take, "chunk plaintext")
    remaining = remaining - int64(take)
  readExactly(fIn, expected, expected.len, "chunk tag")
  finalizeChunkTag(st, actual)
  if not constantTimeEqual(expected, actual):
    raise newException(ValueError, "chunk authentication tag mismatch")

proc decryptChunkTask*(t: var ChunkTask) {.role: orchestrator,
    tag: "chunkyAead|cryptoBoundary|read|write".} =
  ## t: one chunk to decrypt; `ok`/`err` say how it went. A failed chunk
  ## leaves no output file behind.
  var
    fIn: File = nil
    fOut: File = nil
    h: ChunkHeader = default(ChunkHeader)
    hdr: array[chunkHeaderLen, uint8] = default(array[chunkHeaderLen, uint8])
    st: ChunkCryptoState = default(ChunkCryptoState)
  t.ok = false
  t.err = ""
  if not open(fIn, t.inputPath, fmRead):
    t.err = "failed to open input chunk file"
    return
  if not open(fOut, t.outputPath, fmWrite):
    close(fIn)
    t.err = "failed to open output chunk temp file"
    return
  try:
    hdr = readChunkHeader(fIn)
    h = decodeHeader(hdr)
    requireChunkHeader(h, t)
    initChunkCryptoState(st, h.algo, t.keyXs, t.keyAs, t.keyGs, h.nonce,
      t.bufferBytes, hdr)
    decryptChunkBody(t, h, st, fIn, fOut)
    t.ok = true
  except CatchableError as e:
    t.err = e.msg
  finally:
    close(fIn)
    close(fOut)
  if not t.ok and fileExists(t.outputPath):
    removeFile(t.outputPath)

proc hashChunkBody(t: ChunkTask, fIn: var File): seq[uint8] {.
    role: truthBuilder, tag: "chunkyAead|cryptoBoundary|read".} =
  ## t/fIn: the chunk's bytes, hashed with the task's algorithm.
  var
    buf: seq[uint8] = newSeq[uint8](t.bufferBytes)
    remaining: int64 = t.chunkLen
    take: int = 0
    chunkBytes: seq[uint8] = @[]
    hasher: Blake3Hasher = initBlake3Hasher()
  while remaining > 0:
    take = takeLen(remaining, t.bufferBytes)
    readExactly(fIn, buf, take, "hash bytes")
    if t.hash == haBlake3Tree:
      updateBlake3(hasher, buf.toOpenArray(0, take - 1))
    else:
      chunkBytes.add(buf.toOpenArray(0, take - 1))
    remaining = remaining - int64(take)
  if t.hash == haBlake3Tree:
    return finalBlake3(hasher, chunkHashLen)
  result = gimliXof(@[], @[], chunkBytes, chunkHashLen)

proc hashChunkTask*(t: var ChunkTask) {.role: orchestrator,
    tag: "chunkyAead|cryptoBoundary|read".} =
  ## t: one chunk to hash; `hashs` holds the answer when `ok`.
  var
    fIn: File = nil
  t.ok = false
  t.err = ""
  if not open(fIn, t.inputPath, fmRead):
    t.err = "failed to open hash input"
    return
  try:
    setFilePos(fIn, t.chunkOffset)
    t.hashs = hashChunkBody(t, fIn)
    t.ok = true
  except CatchableError as e:
    t.err = e.msg
  finally:
    close(fIn)

## ╭⟢ running many chunks
##
##   threads (ORC/ARC)   tc workers each take the next index under a lock
##                       and run that one task, until none are left
##   otherwise           one after the other, on this thread

when chunkyThreaded:
  proc fetchTaskIndex(l: var Lock, n: var int): int {.role: actor,
      tag: "chunkyAead".} =
    ## l/n: the next index nobody has taken yet.
    acquire(l)
    result = n
    n = n + 1
    release(l)

  proc taskWorker(ctx: ptr TaskCtx) {.thread, role: orchestrator,
      tag: "chunkyAead".} =
    ## ctx: take the next task until there is none left.
    var
      idx: int = fetchTaskIndex(ctx.l[], ctx.n[])
    while idx < ctx.ts[].len:
      ctx.work(ctx.ts[][idx])
      idx = fetchTaskIndex(ctx.l[], ctx.n[])

  proc runTasksThreaded(ts: var seq[ChunkTask], tc: int, work: TaskWork) {.
      role: orchestrator, tag: "chunkyAead".} =
    ## ts/tc/work: run every task on `tc` worker threads.
    var
      l: Lock = default(Lock)
      n: int = 0
      ctx: TaskCtx = TaskCtx(ts: addr ts, n: addr n, work: work)
      ths: seq[Thread[ptr TaskCtx]] = newSeq[Thread[ptr TaskCtx]](tc)
    initLock(l)
    ctx.l = addr l
    for th in ths.mitems:
      createThread(th, taskWorker, addr ctx)
    for th in ths.mitems:
      joinThread(th)
    deinitLock(l)

proc runTasksSerial*(ts: var seq[ChunkTask], work: TaskWork) {.
    role: orchestrator, tag: "chunkyAead".} =
  ## ts/work: run every task, in order, on this thread.
  for t in ts.mitems:
    work(t)

proc runTasks*(ts: var seq[ChunkTask], tc: int, work: TaskWork) {.
    role: orchestrator, tag: "chunkyAead".} =
  ## ts/tc/work: every task, on threads when this build has them.
  when chunkyThreaded:
    runTasksThreaded(ts, tc, work)
  else:
    runTasksSerial(ts, work)

proc ensureTasksOk*(ts: seq[ChunkTask]) {.role: parser,
    tag: "chunkyAead|validation".} =
  ## ts: finished tasks; the first failure is raised with its own message.
  for t in ts:
    if not t.ok:
      raise newException(IOError, t.err)
