#!/usr/bin/env python3
"""Minimal WebDAV test server for sxbridge-wd (PROPFIND Depth:1 + GET Range)."""
import os, sys, urllib.parse, xml.sax.saxutils as sx
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = sys.argv[1] if len(sys.argv) > 1 else '.'
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 8799
USER = sys.argv[3] if len(sys.argv) > 3 else ''
PASS = sys.argv[4] if len(sys.argv) > 4 else ''

class H(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, fmt, *args):
        sys.stderr.write('%s - %s\n' % (self.address_string(), fmt % args))

    def _auth_ok(self):
        if not USER and not PASS:
            return True
        import base64
        h = self.headers.get('Authorization', '')
        if not h.startswith('Basic '):
            return False
        try:
            got = base64.b64decode(h[6:]).decode()
        except Exception:
            return False
        return got == f'{USER}:{PASS}'

    def _deny(self):
        self.send_response(401)
        self.send_header('WWW-Authenticate', 'Basic realm="dav"')
        self.send_header('Content-Length', '0')
        self.end_headers()

    def _path(self):
        p = urllib.parse.unquote(self.path.split('?', 1)[0])
        segs = [x for x in p.replace('\\', '/').split('/') if x not in ('', '.', '..')]
        return os.path.join(ROOT, *segs) if segs else ROOT

    def do_PROPFIND(self):
        if not self._auth_ok():
            return self._deny()
        fp = self._path()
        if not os.path.exists(fp):
            self.send_response(404); self.send_header('Content-Length', '0'); self.end_headers(); return
        depth = self.headers.get('Depth', '1')
        entries = [fp]
        if depth != '0' and os.path.isdir(fp):
            entries += [os.path.join(fp, n) for n in sorted(os.listdir(fp))]
        out = ['<?xml version="1.0" encoding="utf-8"?>', '<D:multistatus xmlns:D="DAV:">']
        for e in entries:
            rel = '/' + os.path.relpath(e, ROOT).replace(os.sep, '/')
            if rel == '/.':
                rel = '/'
            if os.path.isdir(e):
                rel += '/'
            st = os.stat(e)
            out.append('<D:response><D:href>%s</D:href><D:propstat><D:prop>'
                       '<D:displayname>%s</D:displayname>'
                       '<D:getcontentlength>%d</D:getcontentlength>'
                       '<D:resourcetype>%s</D:resourcetype>'
                       '</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>'
                       % (sx.escape(urllib.parse.quote(rel)), sx.escape(os.path.basename(e.rstrip('/')) or '/'),
                          st.st_size, '<D:collection/>' if os.path.isdir(e) else ''))
        out.append('</D:multistatus>')
        body = '\n'.join(out).encode('utf-8')
        self.send_response(207)
        self.send_header('Content-Type', 'application/xml; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not self._auth_ok():
            return self._deny()
        fp = self._path()
        if not os.path.isfile(fp):
            self.send_response(404); self.send_header('Content-Length', '0'); self.end_headers(); return
        size = os.path.getsize(fp)
        rng = self.headers.get('Range')
        start, end = 0, size - 1
        code = 200
        if rng and rng.startswith('bytes='):
            a, _, b = rng[6:].partition('-')
            try:
                if a:
                    start = int(a)
                    if b: end = min(int(b), size - 1)
                elif b:
                    start = max(0, size - int(b))
                code = 206
            except ValueError:
                pass
        length = max(0, end - start + 1)
        self.send_response(code)
        self.send_header('Content-Type', 'application/octet-stream')
        self.send_header('Content-Length', str(length))
        if code == 206:
            self.send_header('Content-Range', f'bytes {start}-{end}/{size}')
        self.end_headers()
        with open(fp, 'rb') as f:
            f.seek(start)
            left = length
            while left > 0:
                chunk = f.read(min(65536, left))
                if not chunk: break
                self.wfile.write(chunk)
                left -= len(chunk)

if __name__ == '__main__':
    srv = ThreadingHTTPServer(('0.0.0.0', PORT), H)
    print(f'dav test server on 0.0.0.0:{PORT} root={ROOT} auth={bool(USER or PASS)}', flush=True)
    srv.serve_forever()
