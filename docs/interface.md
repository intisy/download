# The interface

Six public headers under `include/download/`, every symbol prefixed `download_`. The request, the answer and the
stream are size-prefixed: the caller sets `size`, the library reads a request only as far as its size covers and fills
only the answer members its size covers, so a member appended later never makes an older caller rebuild. A request or
answer smaller than its first shape is refused. Everything the library allocates is released by the caller with
`download_answer_release` or `download_release`. There is no global state but the test hooks, and every call is safe
from any thread.

## One request

`download_request` (`fetch.h`) names the url, the method (NULL is GET), a body with its content type for a write, whole
`Name: value` header lines, the Authorization value, the validators `etag` and `last_modified`, the limits, the
response header names it wants, an optional proxy with credentials, and an optional cancellation token. Before anything
is sent the library refuses:

- a url that is not https (plain http exists only behind the test hook, compiled out of the shipped library);
- a method that is not 1 to 16 capital letters, a GET carrying a body, a write missing its bytes;
- any header value, header line, Authorization, content type or proxy credential holding a line break;
- a request with neither an overall nor an idle deadline, since it could wait for ever.

TLS is always verified against the system's trust store, with no option to turn it off. A non-GET is never redirected:
its 3xx answers as STATUS, so a body is never sent somewhere the caller did not name. A GET follows at most five
redirects, each one https (or the hook's http), and Authorization reaches only the host and port the url names: a
redirect to another host, or to the same host on another port, is followed without it. Both stacks follow redirects by
hand to hold that rule exactly, whatever the libcurl version.

## Three ways to take the answer

- `download_fetch_into_memory` takes a 2xx body whole into `answer->body`, bounded by the request's byte limit, which a
  whole fetch must set. Any other status answers STATUS without a body.
- `download_fetch_into_file` (`file.h`) writes a 2xx body to a partial file beside the destination, named per process
  and per call, hashing it as it is written, and renames it over the destination only once the hash matches the pinned
  sha256 (64 lowercase hex digits; NULL takes any body and reports its hash). HASH_MISMATCH and every other failure
  remove the partial file and leave the destination as it stood. A 304 to a request that carried no validator is
  refused. Lifted from `spisor/library`'s `runtime/src/fetch.c`.
- `download_fetch_streamed` hands the answer to a `download_stream` of three callbacks: `head` once with the final
  status and the asked headers, `bytes` with each chunk as it arrives and of any final status (so a provider's error
  body reaches it too), and `end` once with the settled answer before the call returns. Either of the first two
  answering STOP ends the transfer as STOPPED_BY_SINK. A `download_cancel` token (`cancel.h`) stopped from any thread
  ends it as CANCELLED; a host binds its own cancellation by calling `download_cancel_stop` from it. A token serves one
  transfer at a time, and a second transfer naming a token in use is refused.

Every answer carries `bytes` and `sha256` of the body taken, and the final answer's `etag` and `last_modified`.

## Limits

`deadline_milliseconds` bounds the whole transfer, `idle_milliseconds` the wait for any next byte (a stream normally
sets only this one), and `connect_milliseconds` the connection (15 seconds when 0, never past the deadline). A
CUT_OFF answer says which ended it in `cut`: SHORT (fewer bytes than the declared length), DEADLINE, IDLE or CONNECT.
`limited` with `byte_limit` bounds the body: a declared length past it is refused as TOO_LARGE before a byte of the
body is read, and an undeclared body is stopped at the limit.

## Response headers by name

`response_header_names` lists the headers the caller wants; `answer->header_values` holds each one's value in the
order asked, or NULL for one not sent, and the stream's `head` hears the same array. The library knows no header a
caller cares about: naula's rate-limit headers, `Retry-After` and a provider's quota headers are each a caller's list.

## Proxies

`proxy` names one `http://host:port`, with `proxy_user` and `proxy_password` sent as Basic credentials on the CONNECT
when given. The library opens a CONNECT tunnel through it and runs TLS to the target end to end inside it, so the
proxy sees the target's host and port and nothing else: no header, no path, no byte of the body. A proxy that refuses
the tunnel is REFUSED naming its status, never a fallback to plain proxying or a direct connection. A proxied request
to this machine's loopback (localhost, 127.x.x.x, [::1]) is refused unsent, and so is a redirect to one, since WinHTTP goes to loopback directly
whatever proxy it is given (see [platforms.md](platforms.md)). Which proxy a request uses is the caller's decision.
With no proxy named the system's own applies: WinHTTP's settings, or libcurl's `HTTPS_PROXY` and `NO_PROXY`; a proxy
the environment names is held to the same tunnel rules.

## The verified store

`download_store_fetch` (`store.h`) answers the file of a sha256 from a store folder, fetching it through
`download_fetch_into_file` when the folder lacks it. The process fetching a hash holds that hash's lock (a file under
`locks/`, an exclusive lock per open file, so two threads exclude each other as two processes do); another process
wanting the same hash waits up to the given time and then reads the first one's result, marked `already_stored`.
`download_store_find` reads by hash only, hashing the file first, and removes a file whose name and content disagree.
A hash answers for its bytes whoever wrote them, which is what makes a store safe to share between programs.
