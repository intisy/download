# The two stacks, as measured

WinHTTP on Windows; libcurl loaded with `dlopen` on Linux and macOS (`libcurl.so.4`, or `/usr/lib/libcurl.4.dylib`
which macOS ships), its option numbers taken from curl's public ABI so nothing is needed at build time. Each fact
below was measured on 2026-12-05 or 2026-12-06 (Windows 11 with its WinHTTP, Ubuntu 24.04 with libcurl 8.5.0 in
Docker, macOS in CI) and is held by a test.

## The CONNECT tunnel keeps TLS end to end

On both stacks an https request through a named proxy is sent as `CONNECT host:443` and then TLS from inside the
tunnel: the proxy fixture that records the tunnel sees a TLS handshake record (`16 03`) as its first bytes and none of
the token, path or header lines (`proxy_test`). Through a fixture that relays the tunnel to raw.githubusercontent.com
the pinned file arrives whole and verified against the real host's certificate while the proxy saw only the CONNECT
and TLS records (`network_test`). WinHTTP takes the proxy per request through `WINHTTP_OPTION_PROXY`; libcurl through
`CURLOPT_PROXY` with `CURLOPT_HTTPPROXYTUNNEL`, and an empty `CURLOPT_NOPROXY` so no `NO_PROXY` can route around it.

## Which proxy a request takes

The first of these that says something, asked anew for every redirect:

1. the proxy the request names;
2. none, for this machine however it is written, `https://localhost` included, and for plain http;
3. none, for a host `NO_PROXY` lists;
4. the proxy `HTTPS_PROXY` names, else the one `ALL_PROXY` names;
5. on Windows the system's own, a PAC script's or WPAD's included; elsewhere none.

The variables mean the same on every system, since `proxy.c` reads them and neither stack does. The rules are libcurl's
([its variables](https://curl.se/libcurl/c/libcurl-env.html),
[`NO_PROXY`](https://curl.se/libcurl/c/CURLOPT_NOPROXY.html)), read 2026-12-27 in the sources of 8.5.0 and 8.24.0;
`environment_proxy_test` holds them.

- **Names**: `https_proxy`, `HTTPS_PROXY`, `all_proxy`, `ALL_PROXY`, and `no_proxy` before `NO_PROXY`. Windows knows no
  difference between the two spellings. An empty variable is as one that is not set. `http_proxy` and `HTTP_PROXY` are
  never read: they name the proxy of plain http, which takes none.
- **A proxy** is `scheme://user:password@host:port`, only the host required. Without a scheme it is `http`; without a
  port 1080, or 443 for `https`. The user and the password are percent-decoded, and a `%` that encodes nothing stands for
  itself. `http` works everywhere; `https`, `socks4`, `socks4a`, `socks5` and `socks5h` only through libcurl, since
  WinHTTP speaks to an http proxy alone.
- **`NO_PROXY`** is a list with commas or blanks between its entries. `*` alone means every host; inside a list it means
  nothing. `example.com`, with or without a dot before it, means that host and every host below it, at any port; an
  entry with a port matches nothing, and neither does `*.example.com`: write `example.com`. An address is compared as an
  address, an IPv6 one written without brackets, and `10.0.0.0/8` means a network. `0.0.0.0/0` means every IPv4 address,
  and a network whose count of bits is no number or too large matches nothing; libcurl reads both so in 8.24.0, while
  8.5.0 takes the first for the address 0.0.0.0 alone and a count that is no number for none. It counts for the
  system's proxy too, not for one the request names.
- **A SOCKS5 proxy is offered the user and the password given with it and nothing else** (`CURLOPT_SOCKS5_AUTH`).
  libcurl left to itself also offers the user's own Kerberos sign-in (measured with 8.19.0). The option came with
  7.55.0, so on libcurl 7.54 a `socks5` or `socks5h` proxy is refused, naming the variable; every other kind works.
- **On Windows a user and a password are UTF-8**, percent-decoded: WinHTTP takes them as UTF-16. `%E9` alone is refused,
  naming the variable, and so are a request's own `proxy_user` and `proxy_password`. libcurl sends any bytes.
- **A value that cannot be used is refused**, naming the variable and never its value, and nothing is sent: no direct
  connection and no other proxy takes its place. This is stricter than libcurl, which connects to a cloud machine's
  credential address, and to the host `user` for a password with a `/` in it.
- **What libcurl reports of a value it cannot read holds the password** (`Unsupported proxy syntax in '...'`, measured
  with 8.19.0). That is one reason why it is never left to read one; the other is that networks in `NO_PROXY` count only
  since 7.86.

## Where each stack would go around a proxy, and what stops it

- **WinHTTP goes straight to a loopback host** whatever proxy is named, with no bypass list and with `<-loopback>`
  alike, and it reads every spelling of one: `[0::1]`, `[0:0:0:0:0:0:0:1]` and `[::0:1]` all went directly to a
  listener on `[::1]` while a check comparing text let them pass. Hosts are therefore read as addresses (`address.c`),
  and a proxied request to any form of loopback is refused before anything is sent (`url.c`).
- **WinHTTP reads its proxy setting as a list**, so a proxy host such as `http=127.0.0.1` names a proxy for http alone
  and leaves an https request with none, sent directly. A proxy host is taken only as a name or a literal address.
- **WinHTTP answers a proxy's refusal of the tunnel as if it were the target's response**: with the check removed, a
  502 to the CONNECT came back as STATUS 502. That holds for the system's own proxy, a PAC script's or WPAD's, as much
  as for a named one, so every https answer counts only when it came over TLS, read from its server certificate, which
  no proxy can forge; one without is REFUSED naming the proxy's status.
- **libcurl hands the proxy's answer to the CONNECT to the header callback**, where a 502 read as the target's status.
  `CURLOPT_SUPPRESS_CONNECT_HEADERS` is set on every request, the environment's proxy included, and a failed tunnel is
  read from `CURLINFO_HTTP_CONNECTCODE`.
- **libcurl before 7.42.1 sent custom headers to the proxy too**; `CURLOPT_HEADEROPT` is set to separate on every
  request.

## What plain http would leak, and what stops it

Measured 2026-12-22 on the same Windows 11 and Ubuntu 24.04.

- **libcurl left to itself sends requests to loopback through the environment's proxy**: with `http_proxy` set, one to
  `http://127.0.0.1` reached the proxy, headers included, and with `HTTPS_PROXY` one to `https://localhost` did.
  `CURLOPT_PROXY` is set empty for every hop that takes no proxy, which overrides every proxy variable (`shipped_test`,
  `environment_proxy_test`).
- **An older libcurl resolves `localhost`** as any name, which no version at hand does; a stand-in libcurl that
  resolves it to 192.0.2.7 is given no socket (`transport_test`).

## Whom WinHTTP signs the Windows user in to, and what stops it

Asked for NTLM or Negotiate, WinHTTP sends the request again with the Windows user's own sign-in, unasked. Measured
2026-12-22 on Windows 11 build 26300, its default policy does so for a server on this machine, https included, for one on
the system proxy's bypass list, and for any proxy, named or the system's.

| hop | what is set | who may be handed the sign-in |
|---|---|---|
| through the system's own proxy, or past it by its bypass list | autologon policy `PROXY_ONLY` (3) | the system's own proxy |
| through a proxy the request or a variable names, given credentials | the same | nobody: the proxy is sent its Basic credentials alone |
| through such a proxy given none, and through no proxy | `WINHTTP_DISABLE_AUTHENTICATION` | nobody |
| any, where Windows refuses the policy | `WINHTTP_DISABLE_AUTHENTICATION` | nobody |

Where Windows takes neither, the request is refused unsent, saying so. The last row costs a sign-in to a corporate proxy, and a named
proxy's Basic credentials, which WinHTTP then leaves out: such a proxy refuses the tunnel with 407.

**Which Windows takes `PROXY_ONLY` Microsoft does not document.** Its
[option flags](https://learn.microsoft.com/en-us/windows/win32/winhttp/option-flags) page, read 2026-12-22, lists HIGH, LOW
and MEDIUM alone and names no minimum version for the option; the value stands only in `winhttp.h` of the Windows SDK
(seen in 10.0.26100), with no version beside it. It is known to be taken by build 26300, where it was measured; any other
Windows is asked, and answered by the last row when it refuses. The same page says that HIGH takes no effect for a server
named `localhost` or by its IP address, which is why HIGH is not the fallback. `system_proxy_test` holds each
row, the refusals through a test hook.

## localhost, when only 127.0.0.1 listens

`localhost` is [::1] first and 127.0.0.1 second, and many local servers listen on 127.0.0.1 alone. Windows tries a
closed port again for about two seconds before it reports it closed, so WinHTTP left to itself took that long for every
connection. The session is therefore given `WINHTTP_OPTION_IPV6_FAST_FALLBACK`; on a request WinHTTP refuses it (12018).
Each cell is five requests, measured 2026-12-27 on Windows 11 build 26300:

| who listens | without the option | with it |
|---|---|---|
| 127.0.0.1 alone | 2031 to 2062 ms | 0 to 16 ms |
| [::1] alone | 0 to 16 ms | 0 to 16 ms |
| both, answered by [::1] | 0 to 16 ms | 0 to 16 ms |
| neither, REFUSED | 4078 to 4109 ms | 4078 to 4094 ms |

- **What it changes**, by Microsoft's
  [option flags](https://learn.microsoft.com/en-us/windows/win32/winhttp/option-flags) page, read 2026-12-27: of a host
  with both kinds of address the first IPv6 one gets 300 ms, then the first IPv4 one the whole connect timeout, then the
  IPv6 one again with the whole timeout. This holds for every host, not for localhost alone. A closed port on this
  machine was given up well before the 300 ms. So where IPv6 needs longer than 300 ms and IPv4 swallows every packet,
  WinHTTP comes back to IPv6 later than `connect_milliseconds` allows: the request ends as CONNECT. The order is the
  page's claim and was not measured; two IPv4 addresses behaved otherwise (see [Deadlines](#deadlines)).
- **The page names no Windows version for it.** A Windows that does not know the option refuses it, which is ignored:
  the request connects as before (`transport_test`, the refusal through a test hook).
- **libcurl does this by itself**: curl for Windows 8.23.0 connected in 2 ms and 8.19.0 in 204 to 208 ms, the delay it
  gives IPv6 before it starts IPv4 beside it. On Linux and macOS there is no
  such wait: all of `transport_test`, with its redirects to localhost, took 1.5 and 1.8 s there.

## Chunks arrive as they land

WinHTTP's read loop asks `WinHttpQueryDataAvailable` and then reads only what is available, and libcurl's write
callback delivers what each read returned, so neither buffers a stream: with a chunked server-sent event stream
pausing 700 ms between parts, the first part reached the sink well before the last was sent (`stream_test`).

## Deadlines

- **WinHTTP's connect timeout is too coarse to bound a connection**: it fires on a grid of four seconds, so 250 ms to
  3 s ended an address that swallows packets after 4.0 s, 5 s after 8.0 s and 15 s after 16.0 s, and neither a TLS
  handshake nor a proxy's answer to a CONNECT is under it. The transfer's own wait ends the connection instead, at 500
  to 550 ms for 500 (`transport_test`).
- **On Windows a second address of the same kind is seldom tried after one that swallows packets.** When WinHTTP's
  timeout fires it ends the whole connection, and the next address gets its turn only once Windows' own TCP gives the
  first one up, after 21 s. Of two IPv4 addresses, the first dead and the second answering, a timeout of 250 ms to 15 s
  never reached the second, and one of 60 s did after 21.2 s (measured 2026-12-27 with the two addresses put in place
  of a lookup's answer). So a shorter timeout for WinHTTP would help no such host and would cut short one that is only
  slow; what reaches the second address is a `connect_milliseconds` above 21 s, with the overall and the idle deadline,
  where set, above it too. A closed port is given up after two seconds, and the next address follows. libcurl tries
  IPv6 and IPv4 side by side, and 8.5.0 gives an address half of what is left while another follows (`lib/connect.c`).
- **WinHTTP's receive timeout fires on a grid of about four seconds**: an idle timeout of 300 ms, 600 ms, 1.2 s or
  2.4 s ended the stream at 3.98 s, and 5 s at 7.97 s. WinHTTP therefore runs asynchronously: each call's completion
  is an event, and the idle deadline and what is left of the overall one bound each wait for it, so they land within
  the scheduler's resolution of their time.
- **Closing a WinHTTP handle from another thread cannot be made safe**: the thread using it reads the handle and then
  calls with it, and a close between the two hands the call a value WinHTTP may already have given to another handle.
  So nothing but the transfer's own thread closes a handle: a stopped token signals an event that ends the wait, and
  the thread then closes the handle itself and waits for its last callback before releasing anything the callbacks use.
- **libcurl has no idle option** (its low-speed limit is an average over seconds), so the idle deadline and the token
  are checked in the transfer-info callback, which libcurl calls at least once a second while it waits and on every
  read while bytes flow. A stop therefore lands within about a second on libcurl and at once on WinHTTP.
- **libcurl waits for a lookup it has started**, even once the request was stopped or its deadline has passed, until the
  resolver gives up. `CURLOPT_QUICK_EXIT` (7.87.0) has it leave the lookup's thread behind instead: with a lookup that
  took 6 s, a stop after 0.5 s was answered after 0.8 s and a deadline of 0.5 s after 0.5 s, both after 6.0 s without
  the option (8.5.0, 2026-12-29, `silent_lookup_test`). The thread ends with its lookup and releases what it holds, read
  in the sources of 7.87.0, 8.5.0, 8.14.1, 8.16.0 to 8.18.0 and 8.24.0-rc3. An older libcurl, such as that of Ubuntu 22.04, still waits.

- **WinHTTP leaves a lookup behind by itself.** A lookup is pending there and holds no thread, and closing the request
  does not wait for it: with one that never ends, a stop and a deadline after 0.5 s were answered after about 0.5 s, for
  the url's name and for the system proxy's (2026-12-29, `pending_lookup_test`). A PAC file that took 6 s to arrive held
  WinHTTP's own resolver no longer than its closing either; that was measured on the resolver alone, not on a request,
  which takes a PAC file from the system's settings only. A lookup call that itself blocked instead of staying
  pending would hold the request until it returned: 6.0 s with one made to.

## What each stack tells of a refused certificate

Seen 2026-12-29 with certificates of a test's own issuer (`certificate_test`): Windows 11 build 26300, libcurl 8.5.0 with
OpenSSL 3.0.13.

- **WinHTTP names every fault at once**, in the flags of its secure failure callback: an expired certificate of an
  unknown issuer is told as both. The error itself, 12175, is the same for all of them.
- **libcurl names the first fault it meets alone**, the issuer before the dates and both before the name. The first two
  are read from `CURLINFO_SSL_VERIFYRESULT`, whose numbers are OpenSSL's and LibreSSL's, the name from libcurl's text,
  the one place where it stands. A libcurl on another TLS library ends as UNACCEPTABLE with libcurl's own text.
- **The test trusts its issuer on Linux alone**, by handing libcurl that file in place of the system's, so a good
  certificate and the faults behind an unknown issuer are seen there. Nothing is installed on any system.

## The session kept open on Windows

Each time the last WinHTTP session of a process closes after a request, WinHTTP leaves one event handle behind for good.
A request opens and closes a session of its own, so 300 requests one after another left 299 handles. The library
therefore keeps one more session open (`kept_session_windows.c`). Measured 2026-12-29 on Windows 11 build 26300 and held
by `kept_session_test`:

| what | handles without it | with it |
|---|---|---|
| 300 requests | +299 | 0 |
| 1000 times: a DLL with the library loaded, one request, unloaded | +1004 | +4 |
| 300 requests of a second copy, the first one unloaded | +308 | +4 |

- **It is opened by the first request and never closed**, neither by an unload nor in `DllMain`: Windows takes it back
  with the process. Closing it on an unload would leave the very handle it saves.
- **All copies of the library in a process share one.** The copy that opens it says so in the process's own atom table,
  which no other process can read or write. Copies whose first requests come at the same moment open one each. WinHTTP
  itself is pinned, since the session outlives the DLL that opened it; that DLL still unloads.
- **Nothing passes between requests through it**: no request is made with it, and WinHTTP holds cookies, connections,
  proxies and sign-ins per session. A cookie set by each answer came back in no request.
- **When it cannot be opened** the request goes on without it and the next one tries again.
- **A DLL may be unloaded as soon as its last request has answered.** WinHTTP's thread could still be returning from the
  library's callback then, and died in the code just taken away: 4 times in about 27,000 loads on a busy PC. Each
  request now waits until the session's last callback has returned (`WINHTTP_OPTION_UNLOAD_NOTIFY_EVENT`): none in 36,000.
  A Windows that does not know the option keeps the gap.
- **At rest it costs nothing that shows**: 45 s after 20 requests a process had 190 handles, 9 threads and 2.1 MB with
  it, 207, 10 and 2.3 MB without.

## What the stacks keep in freed memory

The library overwrites its own blocks before it frees them. What it hands over is copied by the stack, and neither
offers a way to have its copies overwritten. Measured on 2026-12-26 and 2026-12-27 by searching the process's own
memory for a text, in UTF-8 and in wide characters, after the answer was released; no test holds it. WinHTTP is that of
Windows 11 build 26300, libcurl is 8.5.0 with OpenSSL 3.0.13 on Ubuntu 24.04 (x86_64). https is TLS 1.3 to a server on
the same machine: on Windows in a build made for the measurement that took the server's own certificate, on Ubuntu with
that certificate trusted by the system.

| what | WinHTTP, http | WinHTTP, https | libcurl, http | libcurl, https |
|---|---|---|---|---|
| the url | kept | kept | kept | kept |
| a redirect's target | kept | kept | kept | kept |
| request header lines, the authorization included | kept | kept | kept | kept |
| the body sent | not found | not found | kept | kept |
| header lines answered, asked for or not | kept | kept | kept | kept |
| the body answered, a short one | kept | kept | kept in some runs | kept in some runs |
| the proxy's password as written | not found | not found | not found | not found |
| the proxy's user and password in base64 | kept | kept | kept | not found |

- "Not found" is what one search saw, not a promise: freed memory is kept until something else is written there, so
  another order of requests can leave what this one did not.
- The credentials not found with libcurl over https had been sent: the proxy opened its tunnel only to a request that
  carried Basic credentials, and the target's name resolves nowhere, so the 200 came through that tunnel.
- base64 hides nothing: a proxy's password can be read from what is kept.
- libcurl's receive buffer is handed to the callbacks, but its documentation forbids changing a header line there and
  does not allow it for the body, so neither is overwritten. The header lines in the list it is given are the one
  copy it lets the caller reach, and they are overwritten.
- So a process that must hold no trace of an answer ends once it has used it.

## An answer's headers

Measured with WinHTTP of Windows 11 and libcurl 8.19.0 (2026-12-27):

- **WinHTTP sorts them**: the names it knows come first, in its own case, each with its repeats together and in the
  order sent. libcurl hands them on as they came. So the library promises only the order of one name's repeats.
- **WinHTTP reads a value in the machine's code page**, so a UTF-8 value became other text. With
  `WINHTTP_QUERY_FLAG_WIRE_ENCODING` it hands out the bytes. A Windows that does not know the flag is asked for the
  text, which is written back in that code page; a test takes that way too (`answer_head_test`), on a Windows whose
  code page is 1252.
- **WinHTTP writes a request's header in that code page too**: a UTF-8 `é` went out as the one byte `E9`, and a letter
  the page lacks ended the request as error 87. `WinHttpAddRequestHeadersEx` takes the bytes. On a Windows without it
  the bytes are given as that page's characters, and a header whose bytes do not come back the same is refused by its
  name.
- **A request's header with an empty value** WinHTTP sends as `X-A: `, given as bytes or as text, those it knows (`Host`,
  `User-Agent`, `Accept`, `Authorization` and others) included. libcurl drops a line `X-A:` without a word and sends
  `X-A:` for `X-A;`, so the library writes the second (`transport_test`). Only an empty `Connection` is left out, by
  WinHTTP and by libcurl 8.18.0, while 8.5.0 sends it (measured 2026-12-28).
- **What each adds unasked** (measured 2026-12-29): libcurl `Accept: */*`, and `Expect: 100-continue` for a body past
  1 MB, which waits up to a second for leave; both are withheld. WinHTTP says `Content-Length: 0` for a POST and a PUT
  without a body and for no other method.
- **What each tells of a proxy that failed** (measured 2026-12-29): WinHTTP never says that the system's settings gave
  it a proxy, but it looks up one name, and that is then the proxy's and not the url's. libcurl says it for a named proxy
  by its error codes, and since 7.73 why a SOCKS proxy refused; an older one tells a refused login as any refusal.
  Whether a proxy took the connection before a time limit is read from the socket as it closes.
- **What breaks the rules of HTTP**: WinHTTP refuses by itself (12152) a name with a carriage return, a zero byte, a
  blank or a letter past ASCII inside, an empty one, and a value with a control character. libcurl hands all of them on
  but the zero byte, so the library holds the rule itself (`answer_head_test`). A blank between a name and
  its colon WinHTTP takes away unseen, as RFC 9112 asks of a proxy, where libcurl's answer is refused.
- **A folded line** is joined by WinHTTP, which puts two blanks in the place of the line end and keeps those that
  follow, and for the header callback by libcurl from 8.18.0 on. An older one, as Debian 13, Ubuntu 24.04
  and macOS ship, hands its rest on as a line of its own, so the library joins it itself (a stand-in libcurl).
- **A line starting with `HTTP/` in the middle of a head** is no status line: only the first of a head is read as one.
- **Windows hands out the head in two forms**, its bytes and its text; an answer it hands out in neither is refused,
  never taken for one without headers.
- **A tab after the status** is taken for the blank there, as WinHTTP takes it; any other byte after the three digits
  refuses the answer.
- **A system lets a process open so many files and no more**: macOS 256 unless told otherwise, Linux often 1024, Windows
  sets no such limit. libcurl tells a transfer that hit it as a connection or a name that failed, so the library opens
  the sockets itself and hears the reason, and after a failed lookup or start asks the system whether 8 more files can
  be opened, which is what those need at once (`open_files_test`). libcurl is not loaded before those can be opened,
  since macOS's ends the whole process otherwise ("Auto configuration failed"), and a load that failed is tried again by
  the next transfer. A shortage that comes while libcurl loads is told as one: glibc says it only in the text of
  `dlerror`. Another thread that takes the last file between that question and libcurl's start can still end the process
  on macOS.
- **WinHTTP refuses a head past 64 KiB** (12182), which answers as the library's own limit does. In about one of 200
  requests it answers such a head as one it cannot read instead (12152), so that answer is REFUSED naming the error and
  not the limit, without the mark. libcurl takes 100 KB in one line and 300 KB in all, so a
  longer line ends the transfer before the library sees it, as code 100, or in 8.5.0 as a lack of memory, 27. Once the
  status line has come either is told as the library's own limit; a status line that long is told as libcurl tells it.
- **A connection that closes inside the head** libcurl reports as a success, or as a body cut short when the length had
  come (8.5.0 and 8.18.0), so the library refuses every answer whose head did not end. Closed between the two bytes of
  the blank line, it hands over the lone carriage return from 8.18.0 on, which ends no head. WinHTTP refuses it by itself
  (12152, or 12156 for a redirect), with one exception, measured 2026-12-28: after `HTTP/1.1 200 OK` and its line end
  alone it reports success and hands out the same head as for an answer without headers, so that one is taken as whole.

## Trailers and HEAD

- **libcurl hands a chunked answer's trailers, and the blank line ending them, to the header callback**, where a
  trailing `Content-Length: 999` read as the answer's own and cut a whole body short. Header lines are ignored once the
  final head is taken. WinHTTP keeps trailers to itself.
- **WinHTTP answered a HEAD as CUT_OFF**, its declared length never arriving; a HEAD answer is taken without a body on
  both stacks, and libcurl is told so with `CURLOPT_NOBODY`.

## The oldest libcurl

7.54.0, refused below with its version named. Taken from curl's documentation of when each option arrived, not
measured against old builds: `CURLOPT_SUPPRESS_CONNECT_HEADERS` (7.54.0) is the newest the library needs, after
`CURLOPT_HEADEROPT` (7.37.0), `CURLOPT_XFERINFOFUNCTION` (7.32.0), which the streamed path's idle deadline and token
need, and `CURLOPT_NOPROXY` (7.19.4). naula's old 7.58 floor for a token no longer applies: redirects are followed by
hand, so libcurl's own rule for when to drop Authorization is never used.
