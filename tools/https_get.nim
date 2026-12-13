## ---------------------------------------------------------------------
## https_get <- fetch one URL with Bifrost's own TLS 1.3, and say what was checked
## ---------------------------------------------------------------------
##
##   nim r tools/https_get.nim https://acme-staging-v02.api.letsencrypt.org/directory
##   nim r tools/https_get.nim https://example.org/ /path/to/ca-bundle.crt
##
## The certificate chain is checked against the machine's roots (`$SSL_CERT_FILE`
## or /etc/ssl/certs/ca-certificates.crt) or the bundle named as the second
## argument; the host name against the certificate. Prints the status, the
## headers and the first 600 bytes of the body.

import runePragmas
import std/[os, strutils]
import ../src/protocols/tls13/trust_roots
import ../src/protocols/http/level2/https_client
import ../src/protocols/http/types
import ../src/protocols/http/level1/client_response

proc main(): int {.role: orchestrator.} =
  var
    url: string = (if paramCount() >= 1: paramStr(1) else: "")
    bundle: string = (if paramCount() >= 2: paramStr(2) else: "")
    rest: string = ""
    slash: int = 0
    hostPort: string = ""
    host: string = ""
    port: int = 443
    path: string = "/"
    roots: TrustRoots = default(TrustRoots)
    reply: HttpReply = default(HttpReply)
  if not url.startsWith("https://"):
    echo "usage: https_get https://host[:port]/path [ca-bundle.crt]"
    return 1
  rest = url[8 .. ^1]
  slash = rest.find('/')
  hostPort = (if slash < 0: rest else: rest[0 ..< slash])
  path = (if slash < 0: "/" else: rest[slash .. ^1])
  host = hostPort.split(':')[0]
  if ':' in hostPort:
    port = parseInt(hostPort.split(':')[1])
  roots = loadRootsFile(bundle)
  if not roots.ok:
    echo "roots: ", roots.err
    return 2
  echo "roots: ", roots.roots.len, " usable, ", roots.skipped, " skipped"
  reply = httpsRequest(host, port, "GET", path, @[], "", roots.roots)
  if not reply.ok:
    echo "FAILED: ", reply.err
    return 3
  echo "status: ", reply.status
  for h in reply.headers:
    echo "  ", h.name, ": ", h.value
  echo reply.body[0 ..< min(600, reply.body.len)]
  result = 0

quit(main())
