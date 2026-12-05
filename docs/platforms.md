# The two stacks, as measured

WinHTTP on Windows; libcurl loaded with `dlopen` on Linux and macOS (`libcurl.so.4`, or `/usr/lib/libcurl.4.dylib`
which macOS ships), its option numbers taken from curl's public ABI so nothing is needed at build time. Each fact
below was measured on 2026-12-05 (Windows 11 with its WinHTTP, Ubuntu 24.04 with libcurl 8.5.0 in Docker, macOS in
CI) and is held by a test.

## The CONNECT tunnel keeps TLS end to end

On both stacks an https request through a named proxy is sent as `CONNECT host:443` and then TLS from inside the
tunnel: the proxy fixture that records the tunnel sees a TLS handshake record (`16 03`) as its first bytes and none of
the token, path or header lines (`proxy_test`). Through a fixture that relays the tunnel to raw.githubusercontent.com
the pinned file arrives whole and verified against the real host's certificate while the proxy saw only the CONNECT
and TLS records (`network_test`). WinHTTP takes the proxy per request through `WINHTTP_OPTION_PROXY`; libcurl through
`CURLOPT_PROXY` with `CURLOPT_HTTPPROXYTUNNEL`, and an empty `CURLOPT_NOPROXY` so no `NO_PROXY` can route around it.

## Where each stack would go around a proxy, and what stops it

- **WinHTTP goes straight to a loopback host** whatever proxy is named, with no bypass list and with `<-loopback>`
  alike, so a proxied request to loopback is refused before anything is sent (`request.c`).
- **WinHTTP answers a proxy's refusal of the tunnel as if it were the target's response.** An answer to a proxied
  request counts only when it came over TLS, read from its server certificate, which the proxy cannot forge; one without
  is REFUSED naming the proxy's status.
- **libcurl hands the proxy's answer to the CONNECT to the header callback**, where a 502 read as the target's status.
  `CURLOPT_SUPPRESS_CONNECT_HEADERS` is set on every request, the environment's proxy included, and a failed tunnel is
  read from `CURLINFO_HTTP_CONNECTCODE`.
- **libcurl before 7.42.1 sent custom headers to the proxy too**; `CURLOPT_HEADEROPT` is set to separate on every
  request.

## Chunks arrive as they land

WinHTTP's read loop asks `WinHttpQueryDataAvailable` and then reads only what is available, and libcurl's write
callback delivers what each read returned, so neither buffers a stream: with a chunked server-sent event stream
pausing 700 ms between parts, the first part reached the sink well before the last was sent (`stream_test`).

## Deadlines

- **WinHTTP's receive timeout fires on a grid of about four seconds**: an idle timeout of 300 ms, 600 ms, 1.2 s or
  2.4 s ended the stream at 3.98 s, and 5 s at 7.97 s. So the idle deadline is a thread pool timer re-armed on every
  chunk, and the overall deadline another, each closing the request handle, which is how a synchronous WinHTTP call is
  cancelled; after the change the same probes ended 4 to 47 ms after their deadline (the first, which carried the
  process's start, 247 ms after). A stopped token closes the handle the same way.
- **libcurl has no idle option** (its low-speed limit is an average over seconds), so the idle deadline and the token
  are checked in the transfer-info callback, which libcurl calls at least once a second while it waits and on every
  read while bytes flow. A stop therefore lands within about a second on libcurl and at once on WinHTTP.

## The oldest libcurl

7.54.0, refused below with its version named. Taken from curl's documentation of when each option arrived, not
measured against old builds: `CURLOPT_SUPPRESS_CONNECT_HEADERS` (7.54.0) is the newest the library needs, after
`CURLOPT_HEADEROPT` (7.37.0), `CURLOPT_XFERINFOFUNCTION` (7.32.0), which the streamed path's idle deadline and token
need, and `CURLOPT_NOPROXY` (7.19.4). naula's old 7.58 floor for a token no longer applies: redirects are followed by
hand, so libcurl's own rule for when to drop Authorization is never used.
