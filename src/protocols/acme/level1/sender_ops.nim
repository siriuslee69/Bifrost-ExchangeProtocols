## ---------------------------------------------------------------------
## ACME sender <- one request to the CA over checked HTTPS
## ---------------------------------------------------------------------
##
## `AcmeSend` is "how one request travels". This is the real one: the address is
## read once (`parseHttpsUrl`), then `httpsRequest` connects, checks the CA's
## certificate chain against `roots` and its name against the host, sends, reads.
## Tests pass a fake `AcmeSend` instead, so the whole order can run with no network.

import std/times
import ../../types
import ../../http/level0/https_url_ops
import ../../http/level1/client_response
import ../../http/level2/https_client
import ../types
import ../../http/types
import runePragmas

proc httpsSender*(roots: seq[ByteSeq]; timeoutMs: int = 20_000;
    maxReplyBytes: int = 1_048_576 + 4096): AcmeSend {.role: configurator.} =
  ## roots/timeoutMs/maxReplyBytes: whom to trust, the time one request may take
  ## in all, and the largest reply taken -> the sender.
  result = proc (meth, url: string; headers: seq[HeaderField];
      body: string): HttpReply =
    var
      u: HttpsUrl = parseHttpsUrl(url)
    if not u.ok:
      return HttpReply(ok: false, err: u.err)
    result = httpsRequest(u.host, u.port, meth, u.path, headers, body, roots,
      getTime().toUnix(), timeoutMs, maxReplyBytes)
