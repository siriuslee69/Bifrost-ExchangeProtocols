## ==================================================================
## | file_ops.nim  <-  a whole file, cut into chunks and back        |
## |----------------------------------------------------------------|
## |   encryptFileChunks   file -> chunk0 chunk1 .. + a manifest     |
## |   decryptFileChunks   manifest + chunks -> file                 |
## |   hashFileChunks      file -> one hash (a tree over its chunks) |
## |                                                                 |
## | What happens to ONE chunk is chunk_tasks.nim.                   |
## ==================================================================

import std/os
import std/strutils

import ../level0/types
import ../level0/memory_ops
import ./chunk_tasks
import tyr/hashes/blake3
import tyr/ciphers/gimli_sponge
import runePragmas

const
  maxTagLen = 1024'u16
  maxManifestChunkBytes = 1'i64 shl 40
    ## a manifest may not claim a chunk over 1 TiB (keeps size sums in range)
  maxManifestFileBytes = 1'i64 shl 60

## ╭⟢ shared by all three

proc ensureDir(p: string) {.role: helper, tag: "chunkyAead|write".} =
  if p.len == 0:
    return
  if not dirExists(p):
    createDir(p)

proc calcChunkCount(sz, cs: int64): int {.role: parser,
    tag: "chunkyAead".} =
  if sz <= 0:
    return 1
  result = int((sz + cs - 1) div cs)

proc chunkLenAt(idx: int, chunkBytes, sizeBytes: int64): int64 {.role: math,
    tag: "chunkyAead".} =
  ## idx/chunkBytes/sizeBytes: how many bytes chunk `idx` of the file holds;
  ## the last chunk may be short, and a chunk past the end holds none.
  result = min(chunkBytes, sizeBytes - int64(idx) * chunkBytes)
  if result < 0:
    result = 0

proc requireKey32(s: ChunkyCipherState, idx: int,
    name: string): array[32, uint8] {.role: parser,
    tag: "chunkyAead|cryptoBoundary|validation".} =
  if s.keys.len <= idx:
    raise newException(ValueError, "missing symmetric key for " & name)
  result = s.keys[idx]

proc zeroKey32(): array[32, uint8] {.role: helper,
    tag: "chunkyAead|cryptoBoundary".} =
  result = default(array[32, uint8])

proc chunkKeys(s: ChunkyCipherState, a: ChunkyAlgo): tuple[x, aes,
    g: array[32, uint8]] {.role: parser, tag: "chunkyAead|cryptoBoundary".} =
  ## s/a: the keys each stage of algorithm `a` uses, in the order the state
  ## holds them; a stage `a` does not run gets zeros.
  ##
  ##   algorithm            keys[0]    keys[1]   keys[2]
  ##   XChaCha20+Gimli      xchacha20  gimli
  ##   AES+Gimli            aes-ctr    gimli
  ##   XChaCha20+AES+Gimli  xchacha20  aes-ctr   gimli
  case a
  of caXChaCha20Gimli:
    result = (requireKey32(s, 0, "xchacha20"), zeroKey32(),
      requireKey32(s, 1, "gimli"))
  of caAesGimli:
    result = (zeroKey32(), requireKey32(s, 0, "aes-ctr"),
      requireKey32(s, 1, "gimli"))
  of caXChaCha20AesGimli:
    result = (requireKey32(s, 0, "xchacha20"), requireKey32(s, 1, "aes-ctr"),
      requireKey32(s, 2, "gimli"))

## ╭⟢ encrypt

proc requireNonce24(s: ChunkyCipherState): array[24, uint8] {.role: parser,
    tag: "chunkyAead|cryptoBoundary|validation".} =
  result = s.nonce

proc resolveOutputDir(i, o: string, opt: ChunkyOptions): string {.
    role: configurator, tag: "chunkyAead".} =
  var
    parts: tuple[dir, name, ext: string] = (dir: "", name: "", ext: "")
  if o.len > 0:
    return o
  if opt.outputDir.len > 0:
    return opt.outputDir
  parts = splitFile(i)
  result = joinPath(parts.dir, parts.name & ".chunks")

proc resolveTagLen(opt: ChunkyOptions, s: ChunkyCipherState): uint16 {.
    role: configurator, tag: "chunkyAead".} =
  if opt.tagLen != 0'u16:
    return opt.tagLen
  if s.tagLen != 0'u16:
    return s.tagLen
  result = defaultTagLen

proc buildChunkName(bs: string, i: int): string {.role: helper,
    tag: "chunkyAead".} =
  result = bs & ".chunk" & $i & ".bin"

proc encryptFileChunks*(i: string, o: string, s: ChunkyCipherState,
    opt: ChunkyOptions): ChunkyManifest {.role: orchestrator,
    tag: "appApi|chunkyAead|cryptoBoundary|write".} =
  ## i: input file path.
  ## o: output directory.
  ## s: encryption state (keys + base nonce).
  ## opt: chunky options.
  var
    outDir: string = ""
    chunkBytes: int64 = 0
    bufferBytes: int = 0
    sizeBytes: int64 = 0
    chunkCount: int = 0
    tagLen: uint16 = 0'u16
    keys: tuple[x, aes, g: array[32, uint8]] = default(tuple[x, aes,
      g: array[32, uint8]])
    baseNonce: array[24, uint8] = default(array[24, uint8])
    tasks: seq[ChunkTask] = @[]
    idx: int = 0
    parts: tuple[dir, name, ext: string] = ("", "", "")
  if not fileExists(i):
    raise newException(IOError, "input file not found")
  outDir = resolveOutputDir(i, o, opt)
  ensureDir(outDir)
  chunkBytes = resolveChunkBytes(opt)
  bufferBytes = resolveBufferBytes(opt)
  sizeBytes = getFileSize(i)
  chunkCount = calcChunkCount(sizeBytes, chunkBytes)
  tagLen = resolveTagLen(opt, s)
  if tagLen == 0'u16 or tagLen > maxTagLen:
    raise newException(ValueError, "invalid tag length")
  if opt.algo notin {caXChaCha20Gimli, caAesGimli, caXChaCha20AesGimli}:
    raise newException(ValueError, "unsupported chunk algorithm")
  if opt.algo != s.algo:
    raise newException(ValueError, "encryption state mismatch")
  keys = chunkKeys(s, opt.algo)
  baseNonce = requireNonce24(s)
  parts = splitFile(i)
  tasks.setLen(chunkCount)
  while idx < chunkCount:
    tasks[idx] = ChunkTask(inputPath: i,
      outputPath: joinPath(outDir, buildChunkName(parts.name, idx)),
      chunkIndex: uint64(idx), chunkOffset: int64(idx) * chunkBytes,
      chunkLen: chunkLenAt(idx, chunkBytes, sizeBytes), baseNonce: baseNonce,
      keyXs: keys.x, keyAs: keys.aes, keyGs: keys.g, tagLen: tagLen,
      bufferBytes: bufferBytes, algo: opt.algo, isFinal: idx == chunkCount - 1)
    idx = idx + 1
  runTasks(tasks, resolveThreadCount(opt, chunkBytes, chunkCount),
    encryptChunkTask)
  ensureTasksOk(tasks)
  result.version = chunkyVersion
  result.algo = opt.algo
  result.chunkBytes = chunkBytes
  result.tagLen = tagLen
  result.chunkCount = chunkCount
  result.originalSize = sizeBytes
  result.baseNonce = baseNonce
  result.fileName = parts.name & parts.ext
  for t in tasks:
    result.chunkFiles.add(extractFilename(t.outputPath))

## ╭⟢ decrypt

proc requireChunkFileName(n: string) {.role: parser,
    tag: "chunkyAead|validation".} =
  ## n: a chunk file name taken from a manifest. It names a file INSIDE the
  ## chunk directory and nothing else: a name with a folder part, a `..`, or a
  ## NUL would let whoever wrote the manifest point the reader at any file.
  if n.len == 0 or n.len > 255 or n == "." or n == "..":
    raise newException(ValueError, "manifest chunk name is not a file name")
  if n.contains({'/', '\\', '\0'}) or extractFilename(n) != n:
    raise newException(ValueError, "manifest chunk name is not a file name")

proc requireManifestShape(m: ChunkyManifest) {.role: parser,
    tag: "chunkyAead|validation".} =
  ## m: a manifest, as handed in by a caller who may have read it from disk
  ## or a stranger. The numbers are bounded BEFORE any is multiplied, so a
  ## manifest cannot make the size arithmetic overflow, and the count has to
  ## agree with the size: a count edited alone is refused here, and one edited
  ## together with the size is caught by the last-chunk flag in the tag.
  var
    i: int = 0
  if m.chunkBytes <= 0 or m.chunkBytes > maxManifestChunkBytes:
    raise newException(ValueError, "manifest chunk size out of range")
  if m.originalSize < 0 or m.originalSize > maxManifestFileBytes:
    raise newException(ValueError, "manifest file size out of range")
  if m.tagLen == 0'u16 or m.tagLen > maxTagLen:
    raise newException(ValueError, "manifest tag length out of range")
  if m.chunkCount <= 0:
    raise newException(ValueError, "manifest has no chunks")
  if m.chunkCount != calcChunkCount(m.originalSize, m.chunkBytes):
    raise newException(ValueError, "manifest chunk count does not fit its file size")
  if m.chunkFiles.len != m.chunkCount:
    raise newException(ValueError, "manifest chunk list mismatch")
  while i < m.chunkFiles.len:
    requireChunkFileName(m.chunkFiles[i])
    i = i + 1

proc removeIfPresent(p: string) {.role: actor, tag: "chunkyAead|write".} =
  ## p: a temporary file, gone afterwards.
  if fileExists(p):
    removeFile(p)

proc appendChunkFile(fOut: var File, path: string,
    buf: var seq[uint8]) {.inline, role: dataWriter,
    tag: "chunkyAead|write".} =
  ## fOut/path/buf: copy one chunk file onto the end of the merged output.
  ## The buffer is the caller's, so a merge of many chunks allocates once
  ## rather than once per chunk.
  var
    fIn: File = nil
    got: int = 1
  if not open(fIn, path, fmRead):
    raise newException(IOError, "failed to open chunk for merge")
  try:
    got = fIn.readBuffer(addr buf[0], buf.len)
    while got > 0:
      writeExactly(fOut, buf, got, "merged output")
      got = fIn.readBuffer(addr buf[0], buf.len)
  finally:
    close(fIn)

proc mergeChunks(paths: seq[string], outPath: string, b: int) {.
    role: dataWriter, tag: "chunkyAead|write".} =
  ## paths/outPath/b: the chunk files, in order, as one file.
  var
    fOut: File = nil
    buf: seq[uint8] = newSeq[uint8](b)
  if not open(fOut, outPath, fmWrite):
    raise newException(IOError, "failed to open merge output")
  try:
    for p in paths:
      appendChunkFile(fOut, p, buf)
  finally:
    close(fOut)

proc decryptFileChunks*(m: ChunkyManifest, iDir: string, oFile: string,
    s: ChunkyCipherState, opt: ChunkyOptions) {.role: orchestrator,
    tag: "appApi|chunkyAead|cryptoBoundary|read|write".} =
  ## m: chunk manifest.
  ## iDir: directory containing chunk files.
  ## oFile: output file path.
  ## s: encryption state.
  ## opt: chunky options.
  var
    bufferBytes: int = 0
    keys: tuple[x, aes, g: array[32, uint8]] = default(tuple[x, aes,
      g: array[32, uint8]])
    tasks: seq[ChunkTask] = @[]
    idx: int = 0
    tempDir: string = oFile & ".parts"
    tempFiles: seq[string] = @[]
  requireManifestShape(m)
  if opt.algo != m.algo:
    raise newException(ValueError, "chunk algorithm mismatch")
  if opt.algo != s.algo:
    raise newException(ValueError, "encryption state mismatch")
  bufferBytes = resolveBufferBytes(opt)
  keys = chunkKeys(s, opt.algo)
  ensureDir(tempDir)
  tasks.setLen(m.chunkCount)
  while idx < m.chunkCount:
    tasks[idx] = ChunkTask(inputPath: joinPath(iDir, m.chunkFiles[idx]),
      outputPath: joinPath(tempDir, "chunk_" & $idx & ".bin"),
      chunkIndex: uint64(idx), baseNonce: m.baseNonce, keyXs: keys.x,
      keyAs: keys.aes, keyGs: keys.g, bufferBytes: bufferBytes,
      algo: m.algo, tagLen: m.tagLen,
      chunkLen: chunkLenAt(idx, m.chunkBytes, m.originalSize),
      isFinal: idx == m.chunkCount - 1)
    tempFiles.add(tasks[idx].outputPath)
    idx = idx + 1
  runTasks(tasks, resolveThreadCount(opt, int64(bufferBytes), m.chunkCount),
    decryptChunkTask)
  ensureTasksOk(tasks)
  ensureDir(parentDir(oFile))
  mergeChunks(tempFiles, oFile, bufferBytes)
  for p in tempFiles:
    removeIfPresent(p)
  if dirExists(tempDir):
    removeDir(tempDir)

## ╭⟢ hash

proc hashPair(a, b: seq[uint8], algo: HashAlgo): seq[uint8] {.
    role: truthBuilder, tag: "chunkyAead|cryptoBoundary".} =
  ## a/b/algo: the parent of two tree nodes: hash(a | b).
  if algo == haBlake3Tree:
    return blake3Hash(a & b, chunkHashLen)
  result = gimliXof(@[], @[], a & b, chunkHashLen)

proc nextTreeLevel(current: seq[seq[uint8]], a: HashAlgo): seq[seq[uint8]] {.
    role: truthBuilder, tag: "chunkyAead|cryptoBoundary".} =
  ## current/a: one level up the tree. Pairs are hashed together; an odd
  ## node out is carried up unchanged.
  ##
  ##   h0 h1 h2 h3 h4   ->   H(h0|h1) H(h2|h3) h4
  var
    i: int = 0
  result = newSeqOfCap[seq[uint8]]((current.len + 1) div 2)
  while i + 1 < current.len:
    result.add(hashPair(current[i], current[i + 1], a))
    i = i + 2
  if i < current.len:
    result.add(current[i])

proc buildTreeHash(hs: seq[seq[uint8]], a: HashAlgo): seq[uint8] {.
    role: truthBuilder, tag: "chunkyAead|cryptoBoundary".} =
  ## hs/a: the chunk hashes folded level by level into one root.
  var
    current: seq[seq[uint8]] = hs
  if hs.len == 0:
    return @[]
  while current.len > 1:
    current = nextTreeLevel(current, a)
  result = current[0]

proc hashFileChunks*(i: string, opt: ChunkyOptions,
    a: HashAlgo): seq[uint8] {.role: orchestrator,
    tag: "appApi|chunkyAead|cryptoBoundary|read".} =
  ## i: input file path.
  ## opt: chunky options.
  ## a: hash algorithm.
  ##
  ## Hash tasks stay on one thread: ORC/ARC thread handoff of their seq
  ## payloads caused intermittent corruption in the regression suite.
  var
    chunkBytes: int64 = 0
    bufferBytes: int = 0
    sizeBytes: int64 = 0
    chunkCount: int = 0
    tasks: seq[ChunkTask] = @[]
    idx: int = 0
    hashes: seq[seq[uint8]] = @[]
  if not fileExists(i):
    raise newException(IOError, "input file not found")
  chunkBytes = resolveChunkBytes(opt)
  bufferBytes = resolveBufferBytes(opt)
  sizeBytes = getFileSize(i)
  chunkCount = calcChunkCount(sizeBytes, chunkBytes)
  tasks.setLen(chunkCount)
  while idx < chunkCount:
    tasks[idx] = ChunkTask(inputPath: i,
      chunkOffset: int64(idx) * chunkBytes,
      chunkLen: chunkLenAt(idx, chunkBytes, sizeBytes),
      bufferBytes: bufferBytes, hash: a)
    idx = idx + 1
  runTasksSerial(tasks, hashChunkTask)
  ensureTasksOk(tasks)
  for t in tasks:
    hashes.add(t.hashs)
  result = buildTreeHash(hashes, a)
