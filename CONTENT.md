## What this is

One HTTPS download library in C, so every C program in the tree reaches the network through one audited place. It
fetches over the operating system's own stack (WinHTTP on Windows, libcurl loaded at run time on Linux and macOS),
verifies TLS always, keeps Authorization from any host the url did not name, bounds every transfer by a deadline, an
idle deadline and a byte limit, and proves a file by its pinned sha256 before it is put in place. An answer can be taken
whole into memory, into a file through a partial file renamed only once its hash matches, or streamed chunk by chunk
with a cancellation token. A request can go through an HTTP proxy as a CONNECT tunnel the proxy cannot read, and never
around it. Verified files can be kept in a store shared by hash, which two processes fill only once.

## What it is not

It is not a git client, a catalog reader or a cache of anything but verified bytes, and it provides no API of its own:
it knows no host, forge or project, only the url, hash, limit and headers it is given.

## Where to read on

Start at [docs/README.md](docs/README.md), then [docs/interface.md](docs/interface.md) for the headers and the rules
every request obeys, and [docs/platforms.md](docs/platforms.md) for what each stack was measured to do.
