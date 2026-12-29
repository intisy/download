#ifndef DOWNLOAD_KEPT_SESSION_WINDOWS_H
#define DOWNLOAD_KEPT_SESSION_WINDOWS_H

/**
 * Keeps one WinHTTP session open from the first request to the end of the process, one for all copies of the library in
 * it. No request is ever made through it. When it cannot be opened the request goes on without, and the next one tries
 * again.
 *
 * @implNote Each time the last session of a process closes after a request, WinHTTP leaves an event handle behind.
 */
void download_keep_session(void);

#endif
