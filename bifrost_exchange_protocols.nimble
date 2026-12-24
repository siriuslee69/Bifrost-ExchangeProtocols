import std/[os, strutils, sequtils, hashes]

const
  ## Bifrost keeps these under the shared names: they need its own runNim
  ## (dependency paths) and runGradle (Java setup). The rest of the generic
  ## tasks come from Nimble-Tasks, included at the end of this file.
  ownTasks: array[5, string] = ["test", "runWebui", "buildWebui",
    "buildAndroid", "installAndroid"]
  extraArtifacts: array[3, string] = ["/app/build/", ".android-sdk/",
    ".android-home/"]
  ## The operator CLI for group enrollment (the only CLI; the desktop and
  ## Android nodes under src/clients are multi-device test harnesses).
  cliEntry: string = "src/clients/cli/enrollment.nim"
  LibsodiumTaskShellEnv = "BIFROST_NIMBLE_IN_NIX_SHELL"
  LibsodiumLibNames = [
    "libsodium.so",
    "libsodium.so.23",
    "libsodium.so.24",
    "libsodium.dylib",
    "libsodium.dll"
  ]

## Name, version, description, license and author live in ONE place:
## [project] in configs/default.toml. nix/package.nix reads the same table.
when fileExists(thisDir() & "/../Nimble-Tasks/src/preset.nims"):
  include "../Nimble-Tasks/src/preset.nims"
elif fileExists(thisDir() & "/submodules/Nimble-Tasks/src/preset.nims"):
  include "submodules/Nimble-Tasks/src/preset.nims"
else:
  {.error: "Nimble-Tasks/src/preset.nims not found: update the Nimble-Tasks submodule".}

version       = projectValue("version")
author        = projectValue("author")
description   = projectValue("description")
license       = projectValue("license")
srcDir        = "src"
bin           = @[]
requires "nim >= 1.6.0", "nimsimd >= 1.3.2"   # SIMD-Nexus and Tyr-Crypto need it

## `webui` is NOT required here. Only `src/clients/desktop/app.nim` imports it,
## and Bifrost is a protocol library first: a service that links the wire
## formats should not have to install a GUI toolkit to do it. The `runWebui`
## and `buildWebui` tasks check for it and say how to install it.

proc normalizePath(p: string): string =
  ## Normalize slashes for Nim compiler path arguments.
  result = p.replace('\\', '/')

proc shellPath(p: string): string =
  ## Quote normalized paths so Nimble tasks survive spaces in repo roots.
  result = quoteShell(normalizePath(p))

proc shellCommand(command: string; args: openArray[string]): string =
  ## Build one shell-safe command line for NimScript `exec`/`gorgeEx`.
  var parts: seq[string] = @[shellPath(command)]
  for arg in args:
    parts.add(shellPath(arg))
  result = parts.join(" ")

proc runCommand(command: string; args: openArray[string])

proc otterRootDir(): string =
  var
    candidates: array[2, string] = [
      joinPath(parentDir(getCurrentDir()), "Otter-RepoEvaluation"),
      joinPath(getCurrentDir(), "submodules", "Otter-RepoEvaluation")
    ]
  for path in candidates:
    if fileExists(joinPath(path, "src", "clients", "test_ui", "app.nim")):
      return path
  raise newException(IOError, "Missing Otter-RepoEvaluation")

proc otterTestUiPath(): string =
  var
    name: string = "otter-test-ui"
  when defined(windows):
    name.add(".exe")
  result = joinPath(getCurrentDir(), "build", name)

proc buildOtterTestUi() =
  var
    root: string = otterRootDir()
  if not dirExists(joinPath(getCurrentDir(), "build")):
    mkDir(joinPath(getCurrentDir(), "build"))
  runCommand("nim", @["c", "--path:" & joinPath(root, "src"),
    "--out:" & otterTestUiPath(),
    joinPath(root, "src", "clients", "test_ui", "app.nim")])

proc runCommand(command: string; args: openArray[string]) =
  ## Run one quoted command through NimScript's shell-backed executor.
  exec shellCommand(command, args)

proc probeCommand(command: string; args: openArray[string]):
    tuple[output: string, exitCode: int] =
  ## Run one quoted command and return its combined output plus exit code.
  result = gorgeEx(shellCommand(command, args))

proc captureCommand(command: string; args: openArray[string]): string =
  ## Capture stdout/stderr from one quoted command.
  let probe = probeCommand(command, args)
  result = probe.output
  if probe.exitCode != 0:
    if result.len > 0:
      echo result
    quit(probe.exitCode)

proc dirHasLibsodium(dirPath: string): bool =
  ## Detect one visible libsodium runtime file inside a directory.
  var
    dir: string = ""
    libPath: string = ""
  dir = dirPath.strip()
  if dir.len == 0 or not dirExists(dir):
    return false
  for name in LibsodiumLibNames:
    libPath = joinPath(dir, name)
    if fileExists(libPath):
      return true
  result = false

proc libsodiumAvailable(): bool =
  ## Detect whether libsodium should already be reachable for runtime tests.
  var
    envLibDirs: string = ""
    dir: string = ""
    probe: tuple[output: string, exitCode: int]
  envLibDirs = getEnv("LIBSODIUM_LIB_DIRS").strip()
  if envLibDirs.len > 0:
    for raw in envLibDirs.split({';', ':'}):
      dir = raw.strip()
      if dirHasLibsodium(dir):
        return true
  if findExe("pkg-config").len > 0:
    probe = probeCommand("pkg-config", @["--exists", "libsodium"])
    if probe.exitCode == 0:
      return true
  result = false

proc libsodiumShellReady(): bool =
  ## Detect whether the repo-local Nix shell can provide libsodium.
  result = findExe("nix-shell").len > 0 and fileExists("shell.nix")

proc handoffTestTaskToLibsodiumShell(taskName: string): bool =
  ## Re-run one nimble task inside the repo shell when libsodium is missing.
  var
    cmd: string = ""
  if getEnv(LibsodiumTaskShellEnv) == "1":
    return false
  if libsodiumAvailable():
    return false
  if not libsodiumShellReady():
    quit("libsodium runtime was not detected for nimble " & taskName &
      ". Install libsodium or run inside nix-shell ./shell.nix.", 1)
  cmd = "export " & LibsodiumTaskShellEnv & "=1; nimble " & taskName
  echo "FALLBACK | libsodium missing | nix-shell ./shell.nix | nimble ", taskName
  runCommand("nix-shell", @["./shell.nix", "--run", cmd])
  result = true

var useHermeticTlsCheck = false

proc ensureDir(path: string)

proc findCCompiler(): string =
  ## Resolve a standalone host C compiler for small link probes.
  let envCc = getEnv("CC")
  if envCc.len > 0 and findExe(envCc).len > 0:
    result = normalizePath(envCc)
    return
  let cc = findExe("cc")
  if cc.len > 0:
    result = normalizePath(cc)
    return
  let gcc = findExe("gcc")
  if gcc.len > 0:
    result = normalizePath(gcc)
    return
  let clang = findExe("clang")
  if clang.len > 0:
    result = normalizePath(clang)
    return

proc canRunHermeticTlsCheck(): bool =
  ## Detect whether the repo-local hermetic TLS check is available.
  let tlsCheck = joinPath(getCurrentDir(), "nix", "tls-check.nix")
  result = findExe("nix-build").len > 0 and fileExists(tlsCheck)

proc runHermeticTlsCheck() =
  ## Execute the repo-local hermetic TLS transport/AME session verification path.
  if findExe("nix-build").len == 0:
    echo "nix-build was not found for the hermetic TLS check."
    quit(1)
  runCommand("nix-build", @["nix/tls-check.nix", "--no-out-link"])

proc ensureOpenSslBuildEnv(taskName: string) =
  ## Fail fast with an explicit prerequisite message before `-d:ssl` tasks
  ## reach the linker and emit a raw missing-library error.
  var
    probeName = "openssl_link_probe"
  useHermeticTlsCheck = false
  let pkgConfig = findExe("pkg-config")
  if pkgConfig.len > 0:
    let pkgProbe = probeCommand(pkgConfig, @["--exists", "openssl"])
    if pkgProbe.exitCode == 0:
      return

  let compiler = findCCompiler()
  if compiler.len == 0:
    if canRunHermeticTlsCheck():
      echo "OpenSSL build libraries were not detected for " & taskName &
        "; falling back to nix-build nix/tls-check.nix --no-out-link."
      useHermeticTlsCheck = true
      return
    echo "OpenSSL build libraries are required for " & taskName &
      ", and no standalone C compiler was found for a link probe."
    echo "Install OpenSSL development libraries or run the task inside an environment that provides libssl and libcrypto."
    quit(1)

  when defined(windows):
    probeName = "openssl_link_probe.exe"

  let
    root = getCurrentDir()
    probeDir = normalizePath(joinPath(root, "build", "tls_probe"))
    probeSrc = normalizePath(joinPath(probeDir, "openssl_link_probe.c"))
    probeOut = normalizePath(joinPath(probeDir, probeName))
  ensureDir(probeDir)
  writeFile(probeSrc, "int main(void) { return 0; }\n")
  let linkProbe = probeCommand(compiler,
    @[probeSrc, "-lcrypto", "-lssl", "-o", probeOut])
  if linkProbe.exitCode == 0:
    return

  if canRunHermeticTlsCheck():
    echo "OpenSSL build libraries were not detected for " & taskName &
      "; falling back to nix-build nix/tls-check.nix --no-out-link."
    useHermeticTlsCheck = true
    return

  echo "OpenSSL build libraries are required for " & taskName & "."
  echo "Install OpenSSL development libraries or run the task inside an environment that provides libssl and libcrypto."
  if linkProbe.output.len > 0:
    echo linkProbe.output
  quit(1)

proc ensureDir(path: string) =
  ## Recursively create a directory path with NimScript-safe `mkDir`.
  let dir = normalizePath(path)
  if dir.len == 0 or dirExists(dir):
    return
  let parent = normalizePath(parentDir(dir))
  if parent.len > 0 and parent != dir and not dirExists(parent):
    ensureDir(parent)
  if not dirExists(dir):
    mkDir(dir)

proc resolveDepSrc(repoRoot: string; dep: string): string =
  ## repoRoot: this repo's root.
  ## dep: the dependency whose src/ directory is wanted.
  ##
  ## Looked for in this order, and the first one that exists wins:
  ##
  ##   ../<dep>/src        a sibling checkout, for working on both at once
  ##   submodules/<dep>/src the pinned submodule, what a fresh clone uses
  ##   <dep>/src            a copy dropped in the repo root
  ##
  ## This used to consult a `.iron/.local.gitmodules.toml` override file
  ## first. That directory was removed from the layout and may not be
  ## recreated, so the file could never exist and the TOML reader behind it
  ## was fifty lines nothing could reach. A sibling checkout does the same
  ## job with no file to write.
  var roots: seq[string] = @[]
  if dep == "Tyr-Crypto":
    ## AME lower tiers require the companion pure Ed25519 implementation. When
    ## Tyr is checked out beside Bifrost, keep both projects on that same
    ## revision; standalone clones continue with their pinned submodule.
    roots.add(joinPath(parentDir(repoRoot), dep))
  roots.add(joinPath(repoRoot, "submodules", dep))
  roots.add(joinPath(repoRoot, dep))
  if dep != "Tyr-Crypto":
    roots.add(joinPath(parentDir(repoRoot), dep))

  for root in roots:
    let src = joinPath(root, "src")
    if dirExists(src):
      return normalizePath(src)

  raise newException(IOError,
    "Missing dependency src/ for " & dep &
    ". Checked: " & roots.join(", "))

proc findDirWithPrefix(base, prefix: string): string =
  ## Find the first child directory with a given prefix.
  if not dirExists(base):
    return ""
  for kind, path in walkDir(base):
    if kind == pcDir and splitPath(path).tail.startsWith(prefix):
      return normalizePath(path)
  result = ""

proc resolveNimSimdPath(): string =
  ## Resolve nimsimd from env or nimble package cache.
  let override = getEnv("NIMSIMD_PATH")
  if override.len > 0 and dirExists(override):
    return normalizePath(override)
  let home = getHomeDir()
  let p2 = findDirWithPrefix(joinPath(home, ".nimble", "pkgs2"), "nimsimd-")
  if p2.len > 0:
    return p2
  let p1 = findDirWithPrefix(joinPath(home, ".nimble", "pkgs"), "nimsimd-")
  if p1.len > 0:
    return p1
  result = ""

proc depPaths(repoRoot: string): seq[string] =
  ## Build `--path` compiler arguments for local sibling dependency layout.
  let deps = @[
    "Fylgia-Utils",
    "Tyr-Crypto",
    "SIMD-Nexus",
    "Eir-CompressionAndECC"
  ]
  var paths: seq[string] = @[]
  for dep in deps:
    let src = resolveDepSrc(repoRoot, dep)
    paths.add("--path:" & normalizePath(src))
    if dep == "Tyr-Crypto":
      let root = normalizePath(parentDir(src))
      paths.add("--path:" & root)
      let tyrMeta = normalizePath(joinPath(root, "tools", "meta"))
      if dirExists(tyrMeta):
        paths.add("--path:" & tyrMeta)
      let nestedSimd = normalizePath(joinPath(root, "submodules", "simd_nexus", "src"))
      if dirExists(joinPath(root, "submodules", "simd_nexus", "src")):
        paths.add("--path:" & nestedSimd)
      let flatSimd = normalizePath(joinPath(root, "simd_nexus", "src"))
      if dirExists(joinPath(root, "simd_nexus", "src")):
        paths.add("--path:" & flatSimd)
  let nimsimdPath = resolveNimSimdPath()
  if nimsimdPath.len > 0:
    paths.add("--path:" & normalizePath(nimsimdPath))
  else:
    echo "Warning: nimsimd path was not detected; SIMD-backed tests may fail."
  result = paths

proc cacheDirFor(root: string; mode: string; filePath: string;
    extra: string): string =
  ## Isolate Nim object caches per target/flag-set to avoid stale cross-talk.
  let key = mode & "|" & normalizePath(filePath) & "|" & extra
  let leaf = splitFile(filePath).name & "_" &
    toHex(cast[uint64](hash(key)), 16)
  result = normalizePath(joinPath(root, "nimcache", leaf))

proc runnableOutputPath(filePath: string): string =
  ## Keep runnable helper binaries out of source-controlled trees.
  var
    parts: tuple[dir, name, ext: string]
    binName: string
  parts = splitFile(filePath)
  binName = parts.name
  when defined(windows):
    binName = binName & ".exe"
  if filePath.startsWith("evaluation/tests/"):
    result = joinPath("build", "tests", binName)
  elif filePath.startsWith("examples/"):
    result = joinPath("build", "examples", binName)
  elif filePath.startsWith("evaluation/benchmarks/"):
    result = joinPath("build", "benchmarks", binName)
  elif filePath.startsWith("tools/"):
    result = joinPath("build", "tools", binName)

proc hasExplicitOutputArg(args: openArray[string]): bool =
  ## Detect explicit binary output args so callers can override defaults.
  var
    i: int = 0
  while i < args.len:
    if args[i].startsWith("-o:") or args[i].startsWith("--out:"):
      return true
    i.inc

proc defaultOutputArgs(filePath: string; extraArgs: openArray[string]): seq[string] =
  ## Auto-place runnable helper binaries under ignored build directories.
  var
    t: string = ""
    outPath: string = ""
  if not hasExplicitOutputArg(extraArgs):
    t = runnableOutputPath(filePath)
    if t.len > 0:
      ensureDir(splitFile(t).dir)
      outPath = t.replace('\\', '/')
      result = @["-o:" & outPath]

proc commandPreset(): string =
  ## The `-d:preset=...` given to nimble (e.g. `nimble test -d:preset=iot`),
  ## handed on to every nim call below; "" when none was given.
  var
    i: int = 1
  while i <= paramCount():
    if paramStr(i).startsWith("-d:preset=") or
        paramStr(i).startsWith("--define:preset="):
      return paramStr(i)
    i = i + 1

proc runNim(mode: string; filePath: string;
    extraArgs: openArray[string] = []) =
  ## Execute a Nim command with resolved dependency paths.
  let root = getCurrentDir()
  let extraKey = @extraArgs.join("\x1f") & commandPreset()
  var args: seq[string] = @[mode, "--nimcache:" &
    normalizePath(cacheDirFor(root, mode, filePath, extraKey))]
  args.add(depPaths(root))
  args.add(defaultOutputArgs(filePath, extraArgs))
  if commandPreset().len > 0:
    args.add(commandPreset())
  args.add(extraArgs)
  args.add(normalizePath(filePath))
  runCommand("nim", args)

proc runRepoHygiene(extraArgs: openArray[string] = []) =
  ## Compile and run the repo hygiene tool outside build/ so clean can remove
  ## generated roots without deleting the currently running executable.
  var
    tempTool: string = normalizePath(joinPath(getTempDir(),
      "bifrost_repo_hygiene_tool"))
    tempCache: string = normalizePath(joinPath(getTempDir(),
      "bifrost_repo_hygiene_nimcache"))
    args: seq[string] = @[
      "c",
      "-r",
      "--nimcache:" & tempCache,
      "--out:" & tempTool,
      normalizePath(joinPath("tools", "repo_hygiene.nim"))
    ]
  args.add(extraArgs)
  runCommand("nim", args)

proc ensureAndroidJava() =
  ## Prefer Android Studio's bundled JBR when JAVA_HOME is not configured.
  when defined(windows):
    let studioJbr = r"C:\Program Files\Android\Android Studio\jbr"
    if getEnv("JAVA_HOME").len == 0 and dirExists(studioJbr):
      putEnv("JAVA_HOME", studioJbr)
  let sharedGradleHome = joinPath(parentDir(getCurrentDir()), ".gradle-codex")
  if getEnv("GRADLE_USER_HOME").len == 0 and dirExists(sharedGradleHome):
    putEnv("GRADLE_USER_HOME", sharedGradleHome)

proc runGradle(args: openArray[string]) =
  ## Execute the repo-local Gradle wrapper for Android client tasks.
  ensureAndroidJava()
  ## An SDK unpacked into the repo (`.android-sdk/`, git-ignored) is used
  ## when ANDROID_HOME names no SDK that exists, so a fresh shell builds
  ## without setup.
  if not dirExists(getEnv("ANDROID_HOME")) and
      dirExists(joinPath(getCurrentDir(), ".android-sdk")):
    putEnv("ANDROID_HOME", joinPath(getCurrentDir(), ".android-sdk"))
    putEnv("ANDROID_SDK_ROOT", joinPath(getCurrentDir(), ".android-sdk"))
  let androidRoot = joinPath(getCurrentDir(), "src", "clients", "android")
  when defined(windows):
    runCommand("cmd", @["/c", joinPath(androidRoot, "gradlew.bat"),
      "--project-dir", androidRoot] & @args)
  else:
    runCommand(joinPath(androidRoot, "gradlew"),
      @["--project-dir", androidRoot] & @args)

proc requireWebui(taskName: string): string =
  ## taskName: the task asking for webui, named back in the error message.
  ## Only the desktop client needs webui, so it is not a package requirement.
  ## Checked here instead, where the answer is actionable. Returns the
  ## `--path:` the compiler needs: runNim passes no nimble paths, so finding
  ## the package without handing its folder on still failed with
  ## "cannot open file: webui".
  var
    home: string = getHomeDir()
    found: string = findDirWithPrefix(joinPath(home, ".nimble", "pkgs2"),
      "webui-")
  if found.len == 0:
    found = findDirWithPrefix(joinPath(home, ".nimble", "pkgs"), "webui-")
  if found.len > 0:
    return "--path:" & found.replace('\\', '/')
  quit(
    taskName & " needs the webui package, which Bifrost does not require as a\n" &
    "library dependency. Install it once with:\n\n" &
    "    nimble install webui\n"
  )

task buildLib, "Build the bifrost_exchange_protocols module as a library":
  runNim("c", "src/bifrost_exchange_protocols.nim",
    @["--app:lib", "--outdir:build/lib"])

task vectors, "Regenerate committed BFX2 test vectors":
  runNim("c", "tools/generate_bfx2_vectors.nim", @["-r"])

task benchmarks, "Run the committed protocol benchmark harness":
  runNim("c", "evaluation/benchmarks/bench_protocols.nim", @["-d:release", "-r"])

task benchRelay, "Time how long the relays hold a datagram: relaySuperFastUDP against relayFastExtraFrame":
  runNim("c", "evaluation/benchmarks/bench_relay_forward.nim", @["-d:release", "-r"])

task benchVsTls, "AME handshakes and messages against OpenSSL's TLS 1.3: vector code, then plain code":
  delEnv("OPENSSL_ia32cap")
  runNim("c", "evaluation/benchmarks/vs_tls/bench_vs_tls.nim", @[
    "-d:release", "--threads:on", "-d:tyrSimd=native", "-r"
  ])
  # tells OpenSSL that this processor has no vector instructions
  putEnv("OPENSSL_ia32cap", "~0xffffffffffffffff:~0xffffffffffffffff")
  runNim("c", "evaluation/benchmarks/vs_tls/bench_vs_tls.nim", @[
    "-d:release", "--threads:on", "-d:tyrSimd=scalar", "-d:tyrNoCpuWays", "-r"
  ])
  delEnv("OPENSSL_ia32cap")

task benchLowMem, "Build each tiny-device profile, measure flash/heap/stack, update README":
  runNim("c", "evaluation/benchmarks/lowmem/bench_lowmem_sizes.nim", @["-r"])

task benchmarksServerSimd, "Run protocol benchmarks with server AVX2 batching":
  runNim("c", "evaluation/benchmarks/bench_protocols.nim", @[
    "-d:release", "-d:tyrSimd=avx2", "-r"
  ])

task buildTestUi, "Build the pragma-driven Otter test UI":
  buildOtterTestUi()

task testUi, "Discover Bifrost Otter tests and open the isolated test UI":
  buildOtterTestUi()
  runCommand(otterTestUiPath(), @["--repo-root:" & getCurrentDir()])

task test, "Run bifrost_exchange_protocols tests":
  if not handoffTestTaskToLibsodiumShell("test"):
    runNim("c", "evaluation/tests/test_task_contract.nim", @["-r"])
    runNim("c", "evaluation/tests/test_http_protocol.nim", @["-r"])
    runNim("c", "evaluation/tests/test_acme_protocol.nim", @["-r"])
    runNim("c", "evaluation/tests/test_config_exact.nim", @["-r"])
    runNim("c", "evaluation/tests/test_public_surface.nim", @["-r"])
    runNim("c", "evaluation/tests/test_ame_exchange_paths.nim", @["-r"])
    runNim("c", "evaluation/tests/test_ame_build_flags.nim", @["-r"])
    runNim("c", "evaluation/tests/test_ame_larger_kems.nim", @["-d:release", "-r"])
    runNim("c", "evaluation/tests/test_chunkyaead.nim", @["--threads:on", "-r"])
    runNim("c", "evaluation/tests/test_chunkyaead_cut.nim", @["--threads:on", "-r"])
    runNim("c", "evaluation/tests/test_chunkyaead_threads.nim", @["--threads:on", "-d:release", "-r"])
    runNim("c", "evaluation/tests/test_fomke.nim", @["-r"])
    runNim("c", "evaluation/tests/test_fomke_forward_secrecy.nim", @["-r"])
    runNim("c", "evaluation/tests/test_fomke_jump.nim", @["-r"])
    runNim("c", "evaluation/tests/test_ame_liveness.nim", @["-r"])
    runNim("c", "evaluation/tests/test_archive.nim", @["-r"])
    runNim("c", "evaluation/tests/test_archive_contact.nim", @["-r"])
    runNim("c", "evaluation/tests/test_group_enrollment.nim", @["-r"])
    runNim("c", "evaluation/tests/test_smtp.nim", @["-r"])
    runNim("c", "evaluation/tests/test_smtp_blocks.nim", @["-r"])
    runNim("c", "evaluation/tests/test_smtp_server_tls.nim", @["--threads:on", "-r"])
    runNim("c", "evaluation/tests/test_dump.nim", @["-r"])
    runNim("c", "evaluation/tests/test_ame_open_door.nim", @["-r"])
    runNim("c", "evaluation/tests/test_xhkdf.nim", @["-r"])
    runNim("c", "evaluation/tests/test_ame_handshake_flags.nim", @["-r"])
    runNim("c", "evaluation/tests/test_ame_preset_layout.nim", @["-r"])
    runNim("c", "evaluation/tests/test_ame_session.nim", @["-r"])
    runNim("c", "evaluation/tests/test_ame_change_requests.nim", @["-r"])
    runNim("c", "evaluation/tests/test_ame_send_failures.nim", @["-r"])
    runNim("c", "evaluation/tests/test_ame_dac_client.nim", @["-r"])
    runNim("c", "evaluation/tests/test_ame_header_protection.nim", @["-r"])
    runNim("c", "evaluation/tests/test_ame_handshake_package.nim", @["-r"])
    runNim("c", "evaluation/tests/test_handshake_package.nim", @["-r"])
    runNim("c", "evaluation/tests/test_accept_among.nim", @["-r"])
    runNim("c", "evaluation/tests/test_ame_psk_modes.nim", @["-r"])
    runNim("c", "evaluation/tests/test_ame_dac_relay.nim", @["-r"])
    runNim("c", "evaluation/tests/test_relay_fast_extra_frame.nim", @["-r"])
    runNim("c", "evaluation/tests/test_relay_slow_extract_encrypt.nim", @["-r"])
    runNim("c", "evaluation/tests/test_relay_super_fast_udp.nim", @["-r"])
    runNim("c", "evaluation/tests/test_relay_restriction.nim", @["-r"])
    runNim("c", "evaluation/tests/test_relay_slow_restriction.nim", @["-r"])
    runNim("c", "evaluation/tests/test_relay_super_fast_restriction.nim", @["-r"])
    runNim("c", "evaluation/tests/test_relay_super_fast_brake.nim", @["-r"])
    runNim("c", "evaluation/tests/test_relay_overflow.nim", @["-r"])
    runNim("c", "evaluation/tests/test_relay_super_fast_vip.nim", @["-r"])
    runNim("c", "evaluation/tests/test_dac_brake.nim", @["-r"])
    runNim("c", "evaluation/tests/test_super_fast_control.nim", @["-r"])
    runNim("c", "evaluation/tests/test_udp_shared_port.nim", @["-r"])
    # built with glibc fortify checks: they stop a program that overruns select's table
    runNim("c", "evaluation/tests/test_wait_readable.nim", @["-d:release", "--passC:-O2 -D_FORTIFY_SOURCE=2", "-r"])
    runNim("c", "evaluation/tests/test_mitm_and_loss.nim", @["-r"])
    runNim("c", "evaluation/tests/test_downgrade.nim", @["-d:release", "-d:downgradeStride=32", "-r"])
    runNim("c", "evaluation/tests/test_replay_state.nim", @["-r"])
    runNim("c", "evaluation/tests/test_tls13_downgrade.nim", @["-r"])
    runNim("c", "evaluation/tests/test_tls13_unverified.nim", @["-r"])
    runNim("c", "evaluation/tests/test_attack_surface.nim", @["-r"])
    runNim("c", "evaluation/tests/test_ame_tcp_handshake.nim", @["--threads:on", "-r"])
    runNim("c", "evaluation/tests/test_ame_dac_handshake.nim", @["--threads:on", "-r"])
    runNim("c", "evaluation/tests/test_ame_session_api.nim", @["-r"])

    runNim("c", "evaluation/tests/test_ame_dac_endpoint.nim", @["--threads:on", "-r"])
    runNim("c", "evaluation/tests/test_dac_defaults.nim", @["-r"])
    runNim("c", "evaluation/tests/test_dac_wire.nim", @["-r"])
    runNim("c", "evaluation/tests/test_dac_ack_policy.nim", @["-r"])
    runNim("c", "evaluation/tests/test_dac_ack_modes.nim", @["-r"])
    runNim("c", "evaluation/tests/test_dac_package_repair.nim", @["-r"])
    runNim("c", "evaluation/tests/test_dac_scramble.nim", @["-r"])
    runNim("c", "evaluation/tests/test_dac_link.nim", @["-r"])
    runNim("c", "evaluation/tests/test_dac_link_giveup.nim", @["-r"])
    runNim("c", "evaluation/tests/test_dac_path_adaptation.nim", @["-r"])
    runNim("c", "evaluation/tests/test_dac_link_table.nim", @["-r"])
    runNim("c", "evaluation/tests/test_wire_fuzz.nim", @["-r"])
    runNim("c", "evaluation/tests/test_wire_fuzz_protocols.nim", @["-r"])
    runNim("c", "evaluation/tests/test_transport_ops.nim", @["--threads:on", "-r"])
    runNim("c", "evaluation/tests/test_async_stream_ops.nim", @["-r"])
    runNim("c", "evaluation/tests/test_bfx2_wire.nim", @["-r"])
    runNim("c", "evaluation/tests/test_bfx2_geojson.nim", @["-r"])
    runNim("c", "evaluation/tests/test_bfx2_external_bridge.nim", @["-r"])
    runNim("c", "evaluation/tests/test_lan_message.nim", @["-r"])
    runNim("c", "evaluation/tests/test_ui_contrast.nim", @["-r"])
    runNim("c", "evaluation/tests/test_tls13_foundation.nim", @["-r"])
    runNim("c", "evaluation/tests/test_tls13_big_reply.nim", @["-r"])
    runNim("c", "evaluation/tests/test_tls13_identities.nim", @["-r"])
    runNim("c", "evaluation/tests/test_https_client.nim", @["--threads:on", "-r"])
    runNim("c", "evaluation/tests/test_tls13_socket_server.nim", @["--threads:on", "-r"])
    runNim("c", "evaluation/tests/test_tls13_server_pem.nim", @["--threads:on", "-r"])
    runNim("c", "evaluation/tests/test_socket_read.nim", @["-r"])
    runNim("c", "evaluation/tests/test_tls13_webpki.nim", @["-r"])

task testTls, "Run TLS-enabled transport tests (host OpenSSL or Nix fallback)":
  ensureOpenSslBuildEnv("nimble testTls")
  if useHermeticTlsCheck:
    runHermeticTlsCheck()
  else:
    runNim("c", "evaluation/tests/test_transport_ops.nim", @["--threads:on", "-d:ssl", "-r"])

task testNativeTls, "Run the pure-Nim TLS 1.3 foundation suite":
  runNim("c", "evaluation/tests/test_tls13_foundation.nim", @["-r"])

task testNativeTlsWebpki, "Run TLS 1.3 handshakes with RSA and ECDSA certificates":
  runNim("c", "evaluation/tests/test_tls13_webpki.nim", @["-r"])

task testNativeTlsInterop, "Run native TLS 1.3 client/server interoperability against OpenSSL":
  runNim("c", "tools/run_tls13_openssl_interop.nim", @["-r"])
  runNim("c", "tools/run_tls13_openssl_client_interop.nim", @["-r"])

task exampleAmeExactPath, "Run the exact AME algorithm-path example":
  runNim("c", "examples/ame_exact_path.nim", @["-r"])

task exampleSecurePackage, "Run authority handshake and repaired package example":
  runNim("c", "examples/secure_authority_package.nim", @["-r"])

task exampleRelayFast, "Run the relayFastExtraFrame example: directory, forward, answer":
  runNim("c", "examples/relay_fast_extra_frame.nim", @["-r"])

task exampleSmtpStartTls, "Run the SMTP STARTTLS example: a command slipped in before the switch is dropped":
  runNim("c", "examples/smtp_starttls.nim", @["-r"])

task exampleRelaySlow, "Run the relaySlowExtractEncrypt example: read passes, write refused":
  runNim("c", "examples/relay_slow_extract_encrypt.nim", @["-r"])

task exampleFomke, "Run AME-backed forward-only message ratchet example":
  runNim("c", "examples/fomke_ame_chain.nim", @["-r"])

task testMinimalAme, "Run the AME flag tests under each slim build profile":
  ## Same tests, four builds: full, DAC-only, TCP-only, and the smallest
  ## profile that still completes a session. A flag combination that breaks
  ## a slim build fails here rather than on a device.
  runNim("c", "evaluation/tests/test_ame_build_flags.nim", @["-r"])
  runNim("c", "evaluation/tests/test_ame_build_flags.nim", @[
    "-d:bifrostKems=mlkem,x25519", "-d:bifrostCarriers=dac", "-r"
  ])
  runNim("c", "evaluation/tests/test_ame_build_flags.nim", @[
    "-d:bifrostKems=mlkem,x25519", "-d:bifrostCarriers=tcp", "-r"
  ])
  runNim("c", "evaluation/tests/test_ame_build_flags.nim", @[
    "-d:bifrostKems=mlkem,x25519", "-d:bifrostCarriers=dac",
    "-d:bifrostSigs=ed25519", "-d:bifrostSymmetric=blake3,chacha20", "-r"
  ])
  ## Single slots, not families: LightSaber, ML-KEM-768, Falcon512.
  runNim("c", "evaluation/tests/test_ame_build_flags.nim", @[
    "-d:bifrostKems=lightsaber,mlkem768,x25519",
    "-d:bifrostSigs=ed25519,falcon512",
    "-r"])
  ## XHKDF with and without Gimli: the default branch mask must shrink to
  ## BLAKE3 and still derive, and the full build must keep the GB3HKDF bytes.
  runNim("c", "evaluation/tests/test_xhkdf.nim", @["-r"])
  runNim("c", "evaluation/tests/test_xhkdf.nim", @[
    "-d:bifrostSymmetric=blake3,chacha20", "-r"])


task testHandshakeFlags, "Run the AME handshake-mode tests under each -d:bifrostHandshakes list":
  ## All four modes, each alone, and two mixes. Every build completes a
  ## handshake in each mode it carries and refuses the ones it left out.
  for hs in ["", "am1a", "am1s", "am1p", "am1ps", "am1p,am1ps", "am1a,am1s"]:
    if hs.len == 0:
      runNim("c", "evaluation/tests/test_ame_handshake_flags.nim", @["-r"])
    else:
      runNim("c", "evaluation/tests/test_ame_handshake_flags.nim", @[
        "-d:bifrostHandshakes=" & hs, "-r"])

task testPresetLayout, "Check that a preset's pinned layout always gets its algorithms":
  ## A pinned layout naming a family the flags left out must still build
  ## (-f: warnings are printed only when a module is really compiled, so
  ## every probe forces a full build rather than trusting the cache)
  ## (with a warning), must fail under -d:bifrostStrictConfig, and a Saber
  ## slot larger than -d:saberMaxRank must stop the build.
  const
    fx: string = "evaluation/tests/fixtures/presets/"
    t: string = "evaluation/tests/test_ame_preset_layout.nim"
  var
    probe: tuple[output: string, exitCode: int] = ("", 0)
  runNim("c", t, @["-r"])
  runNim("c", t, @["-d:preset=iot", "-d:expectedMinPqKems=0", "-r"])
  runNim("c", t, @["-d:preset=iot-min", "-d:expectedMinPqKems=0", "-r"])
  runNim("c", t, @["-d:preset=" & fx & "adds_falcon_gimli.toml", "-r"])
  probe = gorgeEx(shellCommand("nim", @["c", "-f", "-r", "-d:preset=" & fx &
    "adds_mlkem.toml", "-o:build/preset_probe_mlkem", t]))
  if probe.exitCode != 0 or not probe.output.contains("uses mlkem768, which -d:bifrostKems left out"):
    quit("a pinned ML-KEM layout did not build with its warning:\n" & probe.output, 1)
  probe = gorgeEx(shellCommand("nim", @["c", "-f", "-d:bifrostStrictConfig",
    "-d:preset=" & fx & "adds_mlkem.toml", "-o:build/preset_probe_strict", t]))
  if probe.exitCode == 0:
    quit("-d:bifrostStrictConfig still added a family the flags left out", 1)
  probe = gorgeEx(shellCommand("nim", @["c", "-f", "-d:preset=" & fx &
    "firesaber_rank2.toml", "-o:build/preset_probe_rank", t]))
  if probe.exitCode == 0 or not probe.output.contains("saberMaxRank=2 is too small"):
    quit("a FireSaber layout built under saberMaxRank=2", 1)
  echo "OK | pinned layouts: added with a warning, refused when strict or too large"

task testDacFlag, "Check that -d:bifrostDac=off removes the adaptive layer":
  ## The wire and the fixed profiles must still build with the flag off, the
  ## adaptive layer must refuse to build, and the umbrella must build both ways.
  runNim("c", "evaluation/tests/dacflag/uses_frames.nim", @["-r"])
  runNim("c", "evaluation/tests/dacflag/uses_frames.nim", @["-d:bifrostDac=off", "-r"])
  runNim("c", "evaluation/tests/dacflag/uses_link.nim", @["-r"])
  runNim("c", "evaluation/tests/dacflag/uses_link_table.nim", @["-r"])
  runNim("c", "evaluation/tests/dacflag/uses_relay.nim", @["-r"])
  runNim("c", "src/bifrost_exchange_protocols.nim", @["-d:bifrostDac=off", "-o:build/dacflag_umbrella"])
  if gorgeEx(shellCommand("nim", @["c", "-d:bifrostDac=off",
      "-o:build/dacflag_probe", "evaluation/tests/dacflag/uses_link.nim"])).exitCode == 0:
    quit("-d:bifrostDac=off still compiled the adaptive layer", 1)
  if gorgeEx(shellCommand("nim", @["c", "-d:bifrostDac=off",
      "-o:build/dacflag_probe_table", "evaluation/tests/dacflag/uses_link_table.nim"])).exitCode == 0:
    quit("-d:bifrostDac=off still compiled the DAC link table", 1)
  if gorgeEx(shellCommand("nim", @["c", "-d:bifrostDac=off",
      "-o:build/dacflag_probe_relay", "evaluation/tests/dacflag/uses_relay.nim"])).exitCode == 0:
    quit("-d:bifrostDac=off still compiled the AME DAC relay", 1)
  echo "OK | -d:bifrostDac=off keeps the wire and refuses the adaptive layer"

task testDac, "Run DAC transport schema/default tests":
  runNim("c", "evaluation/tests/test_dac_defaults.nim", @["-r"])
  runNim("c", "evaluation/tests/test_dac_wire.nim", @["-r"])
  runNim("c", "evaluation/tests/test_dac_ack_policy.nim", @["-r"])
  runNim("c", "evaluation/tests/test_dac_ack_modes.nim", @["-r"])
  runNim("c", "evaluation/tests/test_dac_package_repair.nim", @["-r"])
  runNim("c", "evaluation/tests/test_dac_scramble.nim", @["-r"])
  runNim("c", "evaluation/tests/test_dac_link.nim", @["-r"])
  runNim("c", "evaluation/tests/test_dac_link_giveup.nim", @["-r"])
  runNim("c", "evaluation/tests/test_dac_path_adaptation.nim", @["-r"])
  runNim("c", "evaluation/tests/test_dac_link_table.nim", @["-r"])


  runNim("c", "evaluation/tests/test_ame_dac_relay.nim", @["-r"])



  runNim("c", "evaluation/tests/test_ame_dac_endpoint.nim", @["--threads:on", "-r"])
  runNim("c", "evaluation/tests/test_wire_fuzz.nim", @["-r"])

  runNim("c", "evaluation/tests/test_wire_fuzz_protocols.nim", @["-r"])

task testFuzz, "Run every wire decoder against mutated frames":
  ## The parser surface an attacker reaches first: DAC datagrams and the link
  ## table that routes them, AME frames and protected bodies, BFX2 envelopes,
  ## and the TLS 1.3 record and handshake decoders.
  runNim("c", "evaluation/tests/test_wire_fuzz.nim", @["-r"])
  runNim("c", "evaluation/tests/test_wire_fuzz_protocols.nim", @["-r"])

task testDanger, "Run decoder checks with runtime checks disabled, including both IoT presets":
  runNim("c", "evaluation/tests/test_wire_fuzz.nim", @["-d:danger", "-r"])
  runNim("c", "evaluation/tests/test_wire_fuzz_protocols.nim", @["-d:danger", "-r"])
  for p in ["iot", "iot-min"]:
    runNim("c", "evaluation/tests/test_wire_fuzz_protocols.nim",
      @["-d:preset=" & p, "-d:danger", "-r"])
    runNim("c", "evaluation/tests/test_dac_wire.nim",
      @["-d:preset=" & p, "-d:danger", "-r"])


proc soakRunnerPath(): string =
  ## Where the soak task builds its runner. Named here rather than repeated,
  ## because the task builds to this path and then executes it.
  var
    name: string = "soak_run"
  when defined(windows):
    name.add(".exe")
  result = normalizePath(joinPath(getCurrentDir(), "build", "soak", name))

proc soakSwitch(text: string): string =
  ## text: one command-line word turned into the `--name=value` the runner
  ## reads, or an empty string when it is not one.
  ##
  ## Nimble rewrites what was typed: `--seconds=600` reaches a task as
  ## `--seconds:600`. Both separators are accepted here and both come out as
  ## `=`, so the runner has one shape to parse and the person typing has two.
  var
    body: string = ""
    cut: int = -1
    i: int = 0
  if text.len < 4 or text[0] != '-' or text[1] != '-':
    return ""
  body = text[2 .. ^1]
  while i < body.len:
    if body[i] == ':' or body[i] == '=':
      cut = i
      break
    i = i + 1
  if cut <= 0 or cut >= body.len - 1:
    return ""
  result = "--" & body[0 ..< cut] & "=" & body[cut + 1 .. ^1]

proc soakForwardedArgs(): seq[string] =
  ## Every switch typed AFTER the task name, handed on to the runner.
  ##
  ## Nimble does not forward a task's arguments, so they are read back off the
  ## command line here. Taking only what follows the task name is what keeps
  ## nimble's own switches -- `--hints:off`, `--define:...` and the rest, which
  ## come before it -- out of the runner's way.
  var
    args: seq[string] = commandLineParams()
    switch: string = ""
    seen: bool = false
    i: int = 0
  while i < args.len:
    if seen:
      switch = soakSwitch(args[i])
      if switch.len > 0:
        result.add(switch)
    elif args[i] == "soak":
      seen = true
    i = i + 1

task soak, "Run the AME+DAC soak: separate processes, real sockets, induced loss":
  ## Not part of `nimble test`, deliberately. A test answers in seconds; this
  ## one runs for as long as it is told to and is meant to be watched.
  ##
  ##   nimble soak                                  two minutes, default shape
  ##   nimble soak --seconds=3600 --clients=4       an hour, four client processes
  ##   nimble soak --loss=0 --churn=0 --peers=8     throughput, nothing induced
  ##
  ## Every knob is listed at the top of evaluation/stress/soak/soak_run.nim. A run
  ## that ends with "every process finished clean" saw no payload mismatch and
  ## no escaped exception on any process.
  runNim("c", "evaluation/stress/soak/soak_server.nim",
    @["--threads:on", "-d:release", "--outdir:build/soak"])
  runNim("c", "evaluation/stress/soak/soak_client.nim",
    @["--threads:on", "-d:release", "--outdir:build/soak"])
  runNim("c", "evaluation/stress/soak/soak_run.nim",
    @["-d:release", "--outdir:build/soak"])
  runCommand(soakRunnerPath(), soakForwardedArgs())

task testFomke, "Run XHKDF, AEAD preset, and FOMKE ratchet tests":
  if not handoffTestTaskToLibsodiumShell("testFomke"):
    runNim("c", "evaluation/tests/test_fomke.nim", @["-r"])
    runNim("c", "evaluation/tests/test_fomke_forward_secrecy.nim", @["-r"])
    runNim("c", "evaluation/tests/test_fomke_jump.nim", @["-r"])

task testMitm, "Run on-path attacker, loss, and repair tests":
  if not handoffTestTaskToLibsodiumShell("testMitm"):
    runNim("c", "evaluation/tests/test_mitm_and_loss.nim", @["-r"])
    runNim("c", "evaluation/tests/test_downgrade.nim", @["-d:release", "-d:downgradeStride=32", "-r"])
    runNim("c", "evaluation/tests/test_tls13_downgrade.nim", @["-r"])

task testDowngrade, "Change every byte of every handshake record, in all four trust modes, and require refusal (about 20 s)":
  ## The quick form runs inside `nimble test` (every 32nd byte). This is every byte.
  runNim("c", "evaluation/tests/test_downgrade.nim", @["-d:release", "-d:downgradeStride=1", "-r"])
  runNim("c", "evaluation/tests/test_tls13_downgrade.nim", @["-r"])

task testChunkyAead, "Run CHUNKYAEAD chunk encryption and hash tests":
  runNim("c", "evaluation/tests/test_chunkyaead.nim", @["--threads:on", "-r"])
  runNim("c", "evaluation/tests/test_chunkyaead_cut.nim", @["--threads:on", "-r"])
  runNim("c", "evaluation/tests/test_chunkyaead_threads.nim", @["--threads:on", "-d:release", "-r"])

task testFomkeServerSimd, "Run FOMKE tests with server AVX2 batching":
  if not handoffTestTaskToLibsodiumShell("testFomkeServerSimd"):
    runNim("c", "evaluation/tests/test_fomke.nim", @[
      "-d:release", "-d:tyrSimd=avx2", "-r"
    ])

task examples, "Run all Bifrost examples":
  runNim("c", "examples/ame_exact_path.nim", @["-r"])
  runNim("c", "examples/secure_authority_package.nim", @["-r"])
  runNim("c", "examples/fomke_ame_chain.nim", @["-r"])
  runNim("c", "examples/relay_fast_extra_frame.nim", @["-r"])
  runNim("c", "examples/relay_slow_extract_encrypt.nim", @["-r"])
  runNim("c", "examples/smtp_starttls.nim", @["-r"])

task releaseHygiene, "Check generated and local repo artifacts that should not ship":
  runRepoHygiene(@["--root=."])

task cleanGenerated, "Remove generated and local repo artifacts such as build/, nimcache/, and helper binaries":
  runRepoHygiene(@["--root=.", "--clean"])

task buildAndroid, "Build the Android LAN client debug APK":
  runGradle(@[":androidApp:assembleDebug"])

task runWebui, "Build and run the themed direct-LAN desktop client":
  runNim("c", "src/clients/desktop/app.nim",
    @[requireWebui("nimble runWebui"), "--threads:on", "-r"])

task buildWebui, "Build the themed direct-LAN desktop client for release":
  runNim("c", "src/clients/desktop/app.nim", @[
    requireWebui("nimble buildWebui"), "--threads:on", "-d:release", "--out:build/clients/bifrost-lan-desktop"
  ])

task androidTest, "Run Android client JVM tests and assemble the instrumented test APK":
  runGradle(@[":androidApp:testDebugUnitTest", ":androidApp:assembleDebugAndroidTest"])

task androidConnectedTest, "Run Android client instrumented tests on a connected device":
  runGradle(@[":androidApp:connectedDebugAndroidTest"])

task androidLanTest, "Run direct host-to-Android BMSG exchange over LAN IP":
  runGradle(@[":androidApp:assembleDebug", ":androidApp:assembleDebugAndroidTest"])
  runNim("c", "tools/android_lan_ip_check.nim", @["--threads:on", "-r"])

task installAndroid, "Install the Android LAN client debug APK on a connected device":
  runGradle(@[":androidApp:installDebug"])


## Shared tasks (autopush, switch, applyNightly, updateSubmodules, clean, …):
## the sibling clone wins, the submodule is the fallback. `nimble sharedTasks`
when fileExists(thisDir() & "/../Nimble-Tasks/src/nimbleTasks.nims"):
  include "../Nimble-Tasks/src/nimbleTasks.nims"
elif fileExists(thisDir() & "/submodules/Nimble-Tasks/src/nimbleTasks.nims"):
  include "submodules/Nimble-Tasks/src/nimbleTasks.nims"
else:
  {.error: "Nimble-Tasks not found: git submodule update --init submodules/Nimble-Tasks".}
