# front.py <plain port> : TLS in front of the plain fixture, and a proxy that asks for credentials and tunnels to it
import socket, ssl, sys, threading, os
here = os.path.dirname(os.path.abspath(__file__)); plain = int(sys.argv[1])
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); context.load_cert_chain(here + '/cert.pem', here + '/key.pem')
def pump(a, b):
    try:
        while (d := a.recv(65536)): b.sendall(d)
    except OSError: pass
    try: b.shutdown(socket.SHUT_WR)
    except OSError: pass
def join(a, b):
    t = threading.Thread(target=pump, args=(a, b), daemon=True); t.start(); pump(b, a); t.join(5); a.close(); b.close()
def tls(c):
    try: s = context.wrap_socket(c, server_side=True)
    except OSError as e: print('handshake', e, file=sys.stderr); return
    b = socket.create_connection(('127.0.0.1', plain))
    print(s.version(), file=sys.stderr, flush=True)
    join(s, b)
def head(c):
    d = b''
    while b'\r\n\r\n' not in d:
        g = c.recv(4096)
        if not g: return b''
        d += g
    return d
def proxy(c):
    while True:
        h = head(c)
        if not h: return
        if b'proxy-authorization: basic' in h.lower(): break
        c.sendall(b'HTTP/1.1 407 No\r\nProxy-Authenticate: Basic realm="x"\r\nContent-Length: 0\r\n\r\n')
    c.sendall(b'HTTP/1.1 200 OK\r\n\r\n'); join(c, socket.create_connection(('127.0.0.1', front)))
def listen(what):
    s = socket.socket(); s.bind(('127.0.0.1', 0)); s.listen(20)
    def go():
        while True: threading.Thread(target=what, args=(s.accept()[0],), daemon=True).start()
    threading.Thread(target=go, daemon=True).start(); return s.getsockname()[1]
front = listen(tls); print(front, listen(proxy), flush=True); threading.Event().wait(100)
