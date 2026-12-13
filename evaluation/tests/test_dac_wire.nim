## ---------------------------------------------------------
## DAC Wire Tests <- body codec roundtrips and validation
## ---------------------------------------------------------

import unittest

import ../../src/protocols/types
import ../../src/protocols/dac/types
import ../../src/protocols/dac/level0/wire_helpers
import ../../src/protocols/dac/level0/defaults
import ../../src/protocols/dac/level0/path_stats
import ../../src/protocols/dac/level0/ack_range
import ../../src/protocols/dac/level0/package_commit
import ../../src/protocols/dac/level1/package_manifest
import ../../src/protocols/dac/level1/shard
import ../../src/protocols/dac/level1/repair_hint

suite "DAC wire":
  # {.testKind: tkIntegration.}
  test "fixed-width bodies roundtrip and validate reserved bytes":
    var
      digest: array[32, uint8] = default(array[32, uint8])
      stats: DacPathStats = default(DacPathStats)
      commit: DacPackageCommit = default(DacPackageCommit)
      body: ByteSeq = default(ByteSeq)
      decodedStats: DacPathStats = default(DacPathStats)
      decodedCommit: DacPackageCommit = default(DacPackageCommit)
    digest[0] = 0xAA'u8
    stats = initDacPathStats(120'u32, 15'u16, 3'u16, 1'u16, 1400'u16,
      4'u16, 600'u16)
    commit = initDacPackageCommit(71'u64, digest, 4'u16, 1'u16,
      dcsCommittedWithRepair)

    body = encodeDacPathStats(stats)
    check body.len == dacPathStatsLen
    decodedStats = decodeDacPathStats(body)
    check decodedStats == stats
    body[^1] = 1'u8
    expect ValueError:
      discard decodeDacPathStats(body)

    body = encodeDacPackageCommit(commit)
    check body.len == dacPackageCommitLen
    decodedCommit = decodeDacPackageCommit(body)
    check decodedCommit == commit
    body[^1] = 0xFF'u8
    expect ValueError:
      discard decodeDacPackageCommit(body)

  # {.testKind: tkEdgeCase.}
  test "ack ranges roundtrip and reject malformed shapes":
    var
      ack: DacAckRange = default(DacAckRange)
      body: ByteSeq = default(ByteSeq)
      decoded: DacAckRange = default(DacAckRange)
    ack = initDacAckRange(44'u32, 2'u8)
    addDacAckRange(ack, initDacAckRangeEntry(44'u32, 4'u16))
    addDacAckRange(ack, initDacAckRangeEntry(60'u32, 2'u16))
    body = encodeDacAckRange(ack)
    check body.len == dacAckRangeHeaderLen + (2 * dacAckRangeEntryLen)
    decoded = decodeDacAckRange(body)
    check decoded == ack
    expect ValueError:
      discard initDacAckRangeEntry(44'u32, 0'u16)
    body[4] = 3'u8
    expect ValueError:
      discard decodeDacAckRange(body)

  # {.testKind: tkUnit.}
  test "manifest codec validates chunk counts and repair semantics":
    var
      defaults: DacScenarioDefaults = default(DacScenarioDefaults)
      digest: array[32, uint8] = default(array[32, uint8])
      manifest: DacPackageManifest = default(DacPackageManifest)
      body: ByteSeq = default(ByteSeq)
      decoded: DacPackageManifest = default(DacPackageManifest)
    defaults = dacDefaultsFor(dscBadSignal)
    digest[0] = 0x11'u8
    manifest = initDacPackageManifest(7001'u64, dtcUserData, defaults,
      2048'u64, digest)
    body = encodeDacPackageManifest(manifest)
    check body.len == dacPackageManifestLen
    decoded = decodeDacPackageManifest(body)
    check decoded == manifest
    body[11] = 0'u8
    body[12] = 0'u8
    expect ValueError:
      discard decodeDacPackageManifest(body)
    body = encodeDacPackageManifest(manifest)
    body[17] = uint8(ord(drmNone))
    expect ValueError:
      discard decodeDacPackageManifest(body)

  # {.testKind: tkIntegration.}
  test "payload-carrying bodies roundtrip":
    var
      chunk: DacShard = default(DacShard)
      parity: DacShard = default(DacShard)
      hint: DacRepairHint = default(DacRepairHint)
      repair: DacShard = default(DacShard)
      gapMap: ByteSeq = default(ByteSeq)
      body: ByteSeq = default(ByteSeq)
      decodedChunk: DacShard = default(DacShard)
      decodedParity: DacShard = default(DacShard)
      decodedHint: DacRepairHint = default(DacRepairHint)
      decodedRepair: DacShard = default(DacShard)
    gapMap = @[0b00010000'u8, 0b00000001'u8]
    chunk = dataShard(7001'u64, 2'u32, 1'u16, 1024'u32,
      @[byte 1, 2, 3, 4])
    parity = parityShard(7001'u64, 2'u32, 9'u16, drmReedSolomon,
      @[byte 5, 6, 7])
    hint = initDacRepairHint(7001'u64, 2'u32, 1'u16, 0'u16, 1'u16, gapMap,
      drmTcpExact, drrMissing)
    repair = repairShard(7001'u64, 2'u32, 1'u16, drsTcpExactChunk,
      @[byte 8, 9, 10])

    body = encodeDacShard(chunk)
    check body.len == dacShardHeaderLen[dskData] + chunk.payload.len
    decodedChunk = decodeDacShard(dskData, body)
    check decodedChunk == chunk
    expect ValueError:
      discard decodeDacShard(dskData, @[byte 1, 2, 3])

    body = encodeDacShard(parity)
    check body.len == dacShardHeaderLen[dskParity] + parity.payload.len
    decodedParity = decodeDacShard(dskParity, body)
    check decodedParity == parity
    body[14] = 0xFF'u8
    expect ValueError:
      discard decodeDacShard(dskParity, body)

    body = encodeDacRepairHint(hint)
    check body.len == dacRepairHintFixedLen + hint.gapMap.len
    decodedHint = decodeDacRepairHint(body)
    check decodedHint == hint
    body[^1] = 1'u8
    expect ValueError:
      discard decodeDacRepairHint(body)

    body = encodeDacShard(repair)
    check body.len == dacShardHeaderLen[dskRepair] + repair.payload.len
    decodedRepair = decodeDacShard(dskRepair, body)
    check decodedRepair == repair
    body[14] = 0xFF'u8
    expect ValueError:
      discard decodeDacShard(dskRepair, body)

  # {.testKind: tkUnit.}
  test "parity shards carry a Reed-Solomon payload across the wire":
    var
      shard: DacShard = default(DacShard)
      body: ByteSeq = default(ByteSeq)
      decoded: DacShard = default(DacShard)
    shard = parityShard(7001'u64, 3'u32, 4'u16, drmReedSolomon,
      @[byte 9, 4, 1, 7, 3, 2, 8, 5, 6])
    body = encodeDacShard(shard)
    check body.len == dacShardHeaderLen[dskParity] + shard.payload.len
    decoded = decodeDacShard(dskParity, body)
    check decoded == shard
    check decoded.repairMode == drmReedSolomon
    body[14] = uint8(ord(drmNone))
    expect ValueError:
      discard decodeDacShard(dskParity, body)
