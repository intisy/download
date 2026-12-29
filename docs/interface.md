# The interface

Seven public headers under `include/download/`, every symbol prefixed `download_`. The request, the answer and the
stream are size-prefixed: the caller sets `size`, and each struct has a fixed first shape. The library refuses one
smaller than that, copies from the caller no more than its size covers, and reads every member appended since as zero,
so a member appended later never makes an older caller rebuild. The request's first shape ends at `cancel`;
`secret_header_lines` is the first member appended after it. Everything the library allocates is released by the caller
with `download_answer_release` or `download_release`. There is no global state but the test hooks, and every call is
safe from any thread.

**Every block the library frees is overwritten first**, whole: the body, header lines and values, urls, credentials and
the buffers they passed through, on a failure as on success (`overwrite_test`). What the caller copied is the caller's,
and `detail` stands in its own struct. The two stacks keep copies of their own, which the library cannot reach: see
[platforms.md](platforms.md).

## One request

`download_request` (`fetch.h`) names the url, the method (NULL is GET), a body with its content type for a write, whole
`Name: value` header lines, the Authorization value, secret header lines, the validators `etag` and `last_modified`,
the limits, the response header names it wants, an optional proxy with credentials, an optional cancellation token,
and an optional hop check for redirects. Before anything is sent the library refuses:

- a url that is neither https nor plain http to this machine or a listed private address (see below), or that
  holds a blank, a control character, a backslash or credentials, or whose host is neither a name of letters, digits,
  hyphens and dots nor a literal address in its standard form. A byte past ASCII is refused, since WinHTTP (measured)
  and a libcurl built with IDN map fullwidth `ｌｏｃａｌｈｏｓｔ` or `１２７．０．０．１` onto loopback before they connect, so an
  international name is given as punycode; and `2130706433`, `0x7f000001`, `0177.0.0.1` and `127.1`, which resolvers
  read as 127.0.0.1, are refused;
- a method that is not 1 to 16 capital letters, a GET carrying a body, a write missing its bytes;
- a header line, a header name asked for, Authorization, content type or validator that breaks the rule an answer's
  headers are held to ([below](#every-response-header)), and a proxy credential holding a line break;
- `Content-Length` or `Transfer-Encoding` in a caller's line, whatever its case, by its name: the library sends the
  length of the body it is given, and a second one is read differently by a proxy and the server behind it. Whoever
  hands a client's headers on leaves them out;
- `Authorization`, `Proxy-Authorization` or `Cookie` in `header_lines`, whatever their case;
- a request with neither an overall nor an idle deadline, since it could wait for ever, and any deadline past INT_MAX.

**A header with an empty value is sent with an empty value** on every system, wherever the request holds it: a line
`X-A:`, or an empty Authorization, content type or validator. NULL sends none. An empty `Connection` alone may be left
out, since that header is the stack's own and an empty one says nothing.

TLS is always verified against the system's trust store, with no option to turn it off. A non-GET is never redirected:
its 3xx answers as STATUS, so a body is never sent somewhere the caller did not name, and so does a GET's when the
request sets `redirects_answered`, for a caller that hands the redirect on. Any other GET follows at most five
redirects, each one a url the request may take and, when the request sets a `hop_check`, one that check allows: it
is asked with `hop_context` for every redirect target before that hop is contacted, and a 0 from it ends the transfer
as REFUSED, so a caller that limits where a request may go holds every hop to the same rule. `authorization` and `secret_header_lines` reach only the url's own
origin, its scheme, host and port: a redirect anywhere else is followed without them. `header_lines` go to every hop,
which is why no credential may be among them: an API key belongs in `secret_header_lines`. Hosts are compared with A to
Z folded and nothing else, and a literal address by its bytes. A redirect from a host that is not loopback to one that
is is refused whether or not a proxy is named. That rule reads how a host is written, not what it resolves to: a name
resolving to 127.0.0.1 is followed, so a remote server can still lead the client to a local service through one. Both
stacks follow redirects by hand to hold these rules exactly, whatever the libcurl version. A HEAD request is answered
without a body, whatever length its answer declares.

## Plain http

Plain http reaches two places and nothing on the internet:

- **this machine**: the hosts `localhost`, `127.0.0.1` and `[::1]`, compared as an origin's host is, so `LOCALHOST` and
  `[0:0:0:0:0:0:0:1]` count and `localhost.`, `x.localhost`, `127.0.0.2`, `0.0.0.0` and `[::ffff:127.0.0.1]` do not;
- **an address of the private network the user listed**, which the caller says by setting `user_listed`: IPv4 10/8,
  172.16/12, 192.168/16 and link-local 169.254/16, IPv6 `fc00::/7` and link-local `fe80::/10`. It is written as the
  address. A name such as `nas.local` stays https only, since it can resolve to any machine, and so does an IPv4 address
  inside an IPv6 one. An IPv6 zone is no part of a host the library reads.

**Four addresses are refused by any scheme, listed or not, as a proxy too**: 169.254.169.254, 169.254.170.2,
`fd00:ec2::254` and `fd20:ce::254`, where a cloud machine hands its own credentials to whoever asks
(`download_is_metadata_url`). Every other link-local address stays, since a directly cabled device has one.

**Everything sent to a private address, a key included, can be read by other devices in that network.**
`download_travels_in_clear` (`origin.h`) answers whether a url is one, for whoever shows it to the user.

Such a request is sent straight to its address: never through a proxy the system or the environment names, which would
carry it further in clear text, and never through a named one, which is refused. Over libcurl the address is compared as
the socket is opened with the one the url writes (for `localhost`, any loopback one, since an older libcurl asks the
resolver). WinHTTP is handed the address itself, which it looks up nowhere; `localhost` Windows resolves itself, which
only its hosts file, an administrator's, can change.

A redirect never leads from https to plain http, whatever the hosts, nor from plain http to any other host than these. One
to a private address is followed only with `user_listed` and only where the `hop_check` allows it, or, without a
`hop_check`, to the url's own origin.

`download_may_request` (`origin.h`) answers whether a request may take a url nobody listed, for a caller that keeps a list
of them. The test hook lifts the host rule, and is compiled out of the shipped library.

## Origins

`origin.h` publishes the origin rule above for a caller that decides, before it sends anything, what a url may reach:
`download_same_origin` answers whether two urls are one origin, and `download_origin_text` writes a url's origin as
`scheme://host:port`, the port always named, in at most `DOWNLOAD_ORIGIN_TEXT_SIZE` bytes. Both read a url exactly as a
request does, so a url the library would refuse has no origin and shares none, and a caller's check can never take a
url differently from the transfer that sends it.

## Three ways to take the answer

- `download_fetch_into_memory` takes a 2xx body whole into `answer->body`, bounded by the request's byte limit, which a
  whole fetch must set. Any other status answers STATUS without a body.
- `download_fetch_into_file` (`file.h`) writes a 2xx body to a partial file beside the destination, hashing it as it
  is written, and renames it over the destination only once the hash matches the pinned sha256 (64 lowercase hex
  digits; NULL takes any body and reports its hash). HASH_MISMATCH and every other failure remove the partial file and
  leave the destination as it stood. A 304 to a request that carried no validator is refused. The partial file is named
  `.download-<16 random hex digits>.partial` in the destination's folder, short and of one length whatever the
  destination's name, so a name near NAME_MAX or a path near MAX_PATH never puts the partial file past either; it is
  created only where nothing stands, never through a link at its name;
  something planted there makes the fetch UNWRITABLE. On POSIX it is created readable by its owner alone (mode 0600),
  and the file is given the mode any file the process creates would have, 0666 less the umask, just before it is put
  in place; on Windows it inherits its folder's access rules. Lifted from `spisor/library`'s `runtime/src/fetch.c`.
- `download_fetch_streamed` hands the answer to a `download_stream` of four callbacks: `header` with each header of the
  final answer (see [below](#every-response-header)), `head` once with the final status and the asked headers, `bytes`
  with each chunk as it arrives and of any final status (so a provider's error body reaches it too), and `end` once
  with the settled answer before the call returns. Any of the first three answering STOP ends the transfer as
  STOPPED_BY_SINK. A `download_cancel` token (`cancel.h`) stopped from any thread ends it as CANCELLED; a host binds
  its own cancellation by calling `download_cancel_stop` from it. A token serves one transfer at a time, and a second
  transfer naming a token in use is refused. **With a libcurl before 7.87, such as that of Ubuntu 22.04, a stop and a
  deadline wait for a name lookup that has begun**, until the resolver gives up. Trailers after a chunked body are not read as headers.

**A DLL that carries the library may be unloaded once its last request has answered**, but on a Windows that does not
know `WINHTTP_OPTION_UNLOAD_NOTIFY_EVENT` an unload right after an answer may still crash the process, seldom
([platforms.md](platforms.md)).

Every answer carries `bytes` and `sha256` of the body taken, and the final answer's `etag` and `last_modified`.

## Limits

`deadline_milliseconds` bounds the whole transfer, `idle_milliseconds` the wait for any next byte (a stream normally
sets only this one), and `connect_milliseconds` the connection (15 seconds when 0, never past the deadline): the
name, every address, a proxy's tunnel and the TLS handshake together, anew for each redirect. A CUT_OFF answer says
which ended it in `cut`: SHORT (fewer bytes than the declared length), DEADLINE, IDLE or CONNECT.
`limited` with `byte_limit` bounds the body: a declared length past it is refused as TOO_LARGE before a byte of the
body is read, and an undeclared body is stopped at the limit. A whole fetch reserves at most 1 MiB on the word of a
declared length and doubles from there as bytes arrive, so a server that declares much and sends little costs little
(`memory_test`).

**A process may open no more files than its system lets it**, and every transfer needs a few. One with too few free is
REFUSED, or UNWRITABLE where the file to write could not be made, with the limit in `open_file_limit`, 0 in every other
answer, and never as a network that failed. A name that does not resolve is told that way too while fewer than 8 more
files may be opened, since the resolver's answer does not tell the two apart ([platforms.md](platforms.md)).

**A certificate the system refuses is told as one**: the answer is REFUSED with every fault the system named in
`certificate_faults`, 0 in every other answer, and its `detail` and `fix` say which and what to do.

| fault | what it means | what helps |
|---|---|---|
| `DOWNLOAD_CERTIFICATE_UNTRUSTED` | its issuer is unknown here, as a company's or a self-made one is | first checking that the certificate is that server's own; then, where no other fault is told, installing the issuer's certificate in the system's store, by whoever trusts it |
| `DOWNLOAD_CERTIFICATE_OUT_OF_DATE` | expired, or not valid yet | this machine's date, or a new certificate |
| `DOWNLOAD_CERTIFICATE_OF_ANOTHER_NAME` | it does not name the host asked for | the right name, or a certificate that has it |
| `DOWNLOAD_CERTIFICATE_UNACCEPTABLE` | refused for anything else | a corrected certificate |

There is no way to have a refused certificate accepted: no option, no variable. `detail` names the url the certificate
was shown for, after a redirect the redirect's, and says so when it is an https proxy's own
([platforms.md](platforms.md#what-each-stack-tells-of-a-refused-certificate)).

## What a request carries

**A stream sends no header its caller did not name**, but for `Host`, `Connection` and the framing of a body: no
`User-Agent`, `Accept` or `Expect`, so a request that passes through someone else's stays as it was. A whole fetch into
memory, a file or the store is the library's own errand and says `User-Agent: download` where the caller names none, since
some servers refuse a request without one. `Accept` and `Expect` are added for nobody (`bare_request_test`).

**An empty body is not a missing one**: `body` set with `body_length` 0 sends `Content-Length: 0` with every method that
may carry a body. `body` NULL sends none, except for POST and PUT, which say 0 either way, as HTTP asks of them.

## Response headers by name

`response_header_names` lists the headers the caller wants; `answer->header_values` holds each one's value in the
order asked, or NULL for one not sent, and the stream's `head` hears the same array. The library knows no header a
caller cares about: naula's rate-limit headers, `Retry-After` and a provider's quota headers are each a caller's list.

## Every response header

A stream's `header` hears every header of the final answer before `head`, for a caller that hands an answer on whole. A
name sent more than once is heard once for each, in the order sent. The order of different names is not kept, since
WinHTTP sorts them, nor is the case of a name. A value is the bytes the server sent, in whatever encoding, without the
blanks around it. A 1xx, a followed redirect and a trailer are not heard.

**Some headers belong to the connection the library had and are not handed on to another**: `Connection` and every
header it names, `Keep-Alive`, `Transfer-Encoding`, `Trailer`, `Upgrade` and every `Proxy-*`. They are heard, and
leaving them out is the caller's, which knows where it hands the answer. `Content-Encoding` is handed on: the body is
given as it came, never decoded.

**An answer with a header HTTP does not allow is REFUSED**, whoever takes it and before any of it is heard: a name that
is empty or holds anything but letters, digits and ``!#$%&'*+-.^_`|~``, a control character other than a tab in a value,
and a line that is no header. Handed on, such a header would say something else to whoever reads it next. A blank before
the colon is refused on libcurl and removed by WinHTTP before the library sees it.

**A folded header is joined**: a line that begins with a blank or a tab belongs to the value before it (RFC 9112 5.2),
with one blank between them, or with more where WinHTTP joined them. One that follows no header is refused.

**An answer whose connection closes before its head ended is REFUSED**, whatever of it came, and so is one whose status
line names no status of three digits: taken as it is, it would look like a whole answer with fewer headers and an empty
body. A head cut after its Content-Length is REFUSED too, on every system, and not CUT_OFF. One case cannot be told
apart on Windows, an answer that ends right after its status line: it is taken for one without headers and body (see
[platforms.md](platforms.md)).

**An answer's headers may take 64 KiB** (`DOWNLOAD_HEAD_LIMIT`), whoever takes the answer: a longer head is REFUSED
before any of it is heard, its `head_too_large` 1, so a caller that words its own refusals can name the limit. Both
stacks accept more or less by their version, so the library holds one limit itself. On Linux and macOS the 65,536 bytes
are those of the header lines alone, on Windows those of the whole head, its status line and blank line included.

## Proxies

`proxy` names one `http://host:port`, its host a name of ASCII letters, digits, hyphens and dots or a literal address,
with `proxy_user` and `proxy_password` sent as Basic credentials on the CONNECT when given. Anything else in the host
is refused, since WinHTTP reads its proxy setting as a list and `http=host` there names a proxy for http alone. The
library opens a CONNECT tunnel through the proxy and runs TLS to the target end to end inside it, so the proxy sees the
target's host and port and nothing else: no header, no path, no byte of the body. A proxy that refuses the tunnel is
REFUSED naming its status, never a fallback to plain proxying or a direct connection. A proxied request to this
machine's loopback is refused unsent, however the address is spelled (localhost, 127/8, 0.0.0.0, `[::1]`,
`[0:0:0:0:0:0:0:1]`, `[::]`, `[::ffff:7f00:1]` and every other IPv6 form of loopback, unspecified or IPv4-mapped
127/8), and so is a redirect to one, since WinHTTP goes to loopback directly whatever proxy it is given (see
[platforms.md](platforms.md)). Which proxy a request uses is the caller's decision. With no proxy named the system's
own applies: the variables `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY` on every system, and where they name none, on
Windows the system's settings, a PAC script's or WPAD's included. Plain http and this machine take none. How the variables
are read is in [platforms.md](platforms.md); one that cannot be read refuses the request instead of sending it directly.
A proxy the system or a variable names is held to the same tunnel rules.

**A proxy that failed is told as one**, and never as the server: `proxy_fault` says why, 0 in every other answer.

| fault | what it means |
|---|---|
| `DOWNLOAD_PROXY_UNUSABLE` | the value names no proxy this system can use; nothing was sent |
| `DOWNLOAD_PROXY_NOT_REACHED` | its name is unknown, or it did not take the connection; the answer is CUT_OFF when a time limit ended the try |
| `DOWNLOAD_PROXY_WANTS_SIGN_IN` | it answered 407, or a SOCKS proxy took no login: none was given, or not that one |
| `DOWNLOAD_PROXY_REFUSED_TUNNEL` | it refused the tunnel with any other status, which may be about the server |

`proxy_source` says who named it: the request, a variable, whose name is in `proxy_variable`, or the system. `proxy` is
its address as `scheme://host:port` and never holds a login. It is empty where no host can be read, since such a value may
be a password, and has no port for the system's own proxy, which Windows does not tell. A proxy that
takes the connection and then stays silent or hangs up gets no mark, since the server behind it may be the reason; one
whose certificate was refused has `certificate_faults` instead (`proxy_fault_test`).

**The Windows user's sign-in** is handed to no server, whatever its scheme, host or place on a bypass list, and to no
proxy a request names, which gets the credentials given with it and nothing else: a proxy may come from any list. The
proxy the system's own settings name may be handed it, since that is how a corporate proxy knows its users. How each
Windows is held to that is in [platforms.md](platforms.md).

## What a detail tells

An answer's `detail` is written to logs, so it tells a url without its user part, query and fragment, where a key may
sit; the path stays. Of a url the library does not take, only what surely follows a user part is told.

## The verified store

`download_store_fetch` (`store.h`) answers the file of a sha256 from a store folder, fetching it through
`download_fetch_into_file` when the folder lacks it. The process fetching a hash holds that hash's lock (a file under
`locks/`, an exclusive lock per open file, so two threads exclude each other as two processes do); another process
wanting the same hash waits up to the given time and then reads the first one's result, marked `already_stored`.
`download_store_find` reads by hash only, hashing the file first. A file whose name and content disagree is judged
again under the hash's lock, waited for up to 30 seconds, and removed only if it still disagrees, so a file another
process has just verified and placed is never removed. A hash answers for its bytes whoever wrote them, which is what
makes a store safe to share between programs.

Accepted as they are: a process killed mid-fetch leaves its partial file beside the destination, never read by anyone,
since its name is random and it is only ever renamed once verified; and a store's `locks/` files stay once made, since
removing a lock file another process may be about to open would let two holders lock two different files.
