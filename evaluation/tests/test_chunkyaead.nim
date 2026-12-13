import std/unittest
## otter:vectors  counting bytes as test keys
import std/os

import ../../src/protocols/chunkyaead
import ../../src/protocols/chunkyaead/level1/nonce_ops
import runePragmas

proc toBytes(s: string): seq[uint8] =
  var
    i: int = 0
  result.setLen(s.len)
  while i < s.len:
    result[i] = uint8(ord(s[i]))
    i = i + 1

proc hexNibble(c: char): uint8 =
  if c >= '0' and c <= '9':
    return uint8(ord(c) - ord('0'))
  if c >= 'a' and c <= 'f':
    return uint8(ord(c) - ord('a') + 10)
  if c >= 'A' and c <= 'F':
    return uint8(ord(c) - ord('A') + 10)
  raise newException(ValueError, "invalid hexadecimal character")

proc hexToBytes(s: string): seq[uint8] =
  var
    i: int = 0
  if (s.len and 1) != 0:
    raise newException(ValueError, "hexadecimal text must have even length")
  result.setLen(s.len div 2)
  while i < result.len:
    result[i] = (hexNibble(s[i * 2]) shl 4) or hexNibble(s[i * 2 + 1])
    i = i + 1

proc writeBytes(p: string, bs: seq[uint8]) =
  var
    f: File = default(File)
  if not open(f, p, fmWrite):
    raise newException(IOError, "failed to open output file")
  try:
    if bs.len > 0 and f.writeBuffer(unsafeAddr bs[0], bs.len) != bs.len:
      raise newException(IOError, "failed to write output bytes")
  finally:
    close(f)

proc readBytes(p: string): seq[uint8] =
  var s = readFile(p)
  result = newSeq[uint8](s.len)
  for i, ch in s:
    result[i] = uint8(ord(ch))

proc removeTree(p: string) =
  if not dirExists(p):
    return
  for entry in walkDir(p, relative = false):
    if entry.kind == pcFile:
      removeFile(entry.path)
    elif entry.kind == pcDir:
      removeTree(entry.path)
  if dirExists(p):
    removeDir(p)

proc buildState(keyX, keyA, keyG,
    nonce: seq[uint8]): ChunkyCipherState {.role: configurator.} =
  result = initChunkyCipherState(caXChaCha20AesGimli,
    @[keyX, keyA, keyG], nonce, 64'u16)

proc buildAesGimliState(keyA, keyG,
    nonce: seq[uint8]): ChunkyCipherState {.role: configurator.} =
  result = initChunkyCipherState(caAesGimli, @[keyA, keyG], nonce, 64'u16)

suite "CHUNKYAEAD":
  # {.testKind: tkIntegration.}
  test "encrypt/decrypt roundtrip":
    var tmpDir = joinPath(getTempDir(), "bifrost_chunkyaead_" & $getCurrentProcessId())
    if dirExists(tmpDir):
      removeTree(tmpDir)
    createDir(tmpDir)
    defer:
      removeTree(tmpDir)
    var
      inputPath = joinPath(tmpDir, "input.bin")
      chunkDir = joinPath(tmpDir, "chunks")
      outputPath = joinPath(tmpDir, "output.bin")
      data = newSeq[uint8](256 * 1024)
    for i in 0 ..< data.len:
      data[i] = uint8((i * 17) mod 251)
    writeBytes(inputPath, data)

    var
      keyX = hexToBytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
      keyA = hexToBytes("1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100")
      keyG = hexToBytes("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
      nonce = hexToBytes("000102030405060708090a0b0c0d0e0f1011121314151617")
      state = buildState(keyX, keyA, keyG, nonce)
      opt = initChunkyOptions()
    opt.chunkBytes = 64 * 1024
    opt.bufferBytes = 4096
    opt.outputDir = chunkDir
    opt.maxThreads = 2
    var manifest = encryptFileChunks(inputPath, chunkDir, state, opt)
    decryptFileChunks(manifest, chunkDir, outputPath, state, opt)
    var outBytes = readBytes(outputPath)
    check outBytes == data

  # {.testKind: tkEdgeCase.}
  test "tag mismatch rejects":
    var tmpDir = joinPath(getTempDir(), "bifrost_chunkyaead_tag_" & $getCurrentProcessId())
    if dirExists(tmpDir):
      removeTree(tmpDir)
    createDir(tmpDir)
    defer:
      removeTree(tmpDir)
    var
      inputPath = joinPath(tmpDir, "input.bin")
      chunkDir = joinPath(tmpDir, "chunks")
      outputPath = joinPath(tmpDir, "output.bin")
      data = toBytes("chunky crypto tamper test")
    writeBytes(inputPath, data)

    var
      keyX = hexToBytes("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa00000000000000000000000000000000")
      keyA = hexToBytes("00000000000000000000000000000000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
      keyG = hexToBytes("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbcccccccccccccccccccccccccccccccc")
      nonce = hexToBytes("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
      state = buildState(keyX, keyA, keyG, nonce)
      opt = initChunkyOptions()
    opt.chunkBytes = 1024
    opt.bufferBytes = 256
    opt.outputDir = chunkDir
    var
      manifest = encryptFileChunks(inputPath, chunkDir, state, opt)
      chunkPath = joinPath(chunkDir, manifest.chunkFiles[0])
      f: File = default(File)
    if open(f, chunkPath, fmReadWrite):
      var sz = getFileSize(chunkPath)
      if sz > 0:
        setFilePos(f, sz - 1)
        var b: array[1, uint8] = default(array[1, uint8])
        b[0] = 0'u8
        discard f.writeBuffer(addr b[0], 1)
      close(f)
    expect IOError:
      decryptFileChunks(manifest, chunkDir, outputPath, state, opt)

  # {.testKind: tkRegression, covers: "decryptFileChunks",
  #   pins: "a file with its last chunk cut off opened as if it were whole".}
  test "a file whose last chunk file is gone is refused":
    var
      tmpDir: string = joinPath(getTempDir(), "bifrost_chunkyaead_cut_" & $getCurrentProcessId())
      inputPath: string = joinPath(tmpDir, "input.bin")
      chunkDir: string = joinPath(tmpDir, "chunks")
      outputPath: string = joinPath(tmpDir, "output.bin")
      data: seq[uint8] = newSeq[uint8](3 * 1024 + 100)
      state: ChunkyCipherState = buildState(
        hexToBytes("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa00000000000000000000000000000000"),
        hexToBytes("00000000000000000000000000000000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        hexToBytes("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbcccccccccccccccccccccccccccccccc"),
        hexToBytes("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"))
      opt: ChunkyOptions = initChunkyOptions()
      manifest: ChunkyManifest = ChunkyManifest()
      i: int = 0
    if dirExists(tmpDir):
      removeTree(tmpDir)
    createDir(tmpDir)
    defer:
      removeTree(tmpDir)
    while i < data.len:
      data[i] = uint8((i * 7) mod 253)
      i = i + 1
    writeBytes(inputPath, data)
    opt.chunkBytes = 1024
    opt.bufferBytes = 256
    opt.outputDir = chunkDir
    manifest = encryptFileChunks(inputPath, chunkDir, state, opt)
    check manifest.chunkCount == 4
    ## the server hides the last chunk, then the last two: the manifest the user
    ## holds still says 4, so the open stops and writes no output file
    removeFile(joinPath(chunkDir, manifest.chunkFiles[3]))
    expect IOError:
      decryptFileChunks(manifest, chunkDir, outputPath, state, opt)
    check not fileExists(outputPath)
    removeFile(joinPath(chunkDir, manifest.chunkFiles[2]))
    expect IOError:
      decryptFileChunks(manifest, chunkDir, outputPath, state, opt)
    check not fileExists(outputPath)

  # {.testKind: tkIntegration.}
  test "aes gimli chunk mode roundtrip":
    var tmpDir = joinPath(getTempDir(), "bifrost_chunkyaead_aes_gimli_" & $getCurrentProcessId())
    if dirExists(tmpDir):
      removeTree(tmpDir)
    createDir(tmpDir)
    defer:
      removeTree(tmpDir)
    var
      inputPath = joinPath(tmpDir, "input.bin")
      chunkDir = joinPath(tmpDir, "chunks")
      outputPath = joinPath(tmpDir, "output.bin")
      data = newSeq[uint8](64 * 1024)
    for i in 0 ..< data.len:
      data[i] = uint8((i * 19) mod 251)
    writeBytes(inputPath, data)

    var
      keyA = hexToBytes("1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100")
      keyG = hexToBytes("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
      nonce = hexToBytes("000102030405060708090a0b0c0d0e0f1011121314151617")
      state = buildAesGimliState(keyA, keyG, nonce)
      opt = initChunkyOptions()
    opt.chunkBytes = 16 * 1024
    opt.bufferBytes = 2048
    opt.outputDir = chunkDir
    opt.algo = caAesGimli
    var manifest = encryptFileChunks(inputPath, chunkDir, state, opt)
    decryptFileChunks(manifest, chunkDir, outputPath, state, opt)
    var outBytes = readBytes(outputPath)
    check outBytes == data

  # {.testKind: tkUnit.}
  test "nonce derivation differs":
    var
      base = hexToBytes("000102030405060708090a0b0c0d0e0f1011121314151617")
      bArr: array[24, uint8] = default(array[24, uint8])
    for i in 0 ..< bArr.len:
      bArr[i] = base[i]
    var
      n0 = deriveChunkNonce(bArr, 0'u64)
      n1 = deriveChunkNonce(bArr, 1'u64)
    check n0 != n1

  # {.testKind: tkUnit.}
  test "chunk hash deterministic":
    var tmpDir = joinPath(getTempDir(), "bifrost_chunkyaead_hash_" & $getCurrentProcessId())
    if dirExists(tmpDir):
      removeTree(tmpDir)
    createDir(tmpDir)
    defer:
      removeTree(tmpDir)
    var
      inputPath = joinPath(tmpDir, "input.bin")
      data = newSeq[uint8](8192)
    for i in 0 ..< data.len:
      data[i] = uint8(i mod 251)
    writeBytes(inputPath, data)
    var opt = initChunkyOptions()
    opt.chunkBytes = 2048
    opt.bufferBytes = 512
    var
      h0 = hashFileChunks(inputPath, opt, haBlake3Tree)
      h1 = hashFileChunks(inputPath, opt, haBlake3Tree)
    check h0.len == 32
    check h0 == h1
