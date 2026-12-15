import hashlib, hmac, json, secrets, sqlite3, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from http.cookies import SimpleCookie

root = Path(__file__).resolve().parent
dbfile = root / 'journal.sqlite'
with sqlite3.connect(dbfile) as db:
    db.executescript("""
    CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY,salt BLOB,password BLOB);
    CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,name TEXT,expires INTEGER);
    CREATE TABLE IF NOT EXISTS entries(name TEXT,key TEXT,body TEXT,PRIMARY KEY(name,key));
    """)

class Handler(BaseHTTPRequestHandler):
    def send(self, data, status=200, cookie=None):
        page = isinstance(data,bytes)
        body = data if page else json.dumps(data).encode()
        self.send_response(status)
        self.send_header('Content-Type', ('text/html' if page else 'application/json')+'; charset=utf-8')
        self.send_header('Cache-Control','no-store')
        self.send_header('Content-Length',str(len(body)))
        if cookie is not None:
            self.send_header('Set-Cookie','sid='+cookie+'; Path=/; HttpOnly; SameSite=Strict')
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split('?')[0] in ['/login','/signup','/', '/profile','/plan','/log','/history']:
            return self.send((root/'index.html').read_bytes())
        self.send({},404)

    def do_POST(self):
        try:
            size=int(self.headers.get('Content-Length',0))
            if not 0<size<200000 or self.headers.get('Content-Type')!='application/json':
                return self.send({},400)
            data=json.loads(self.rfile.read(size))
            if not isinstance(data,dict):
                raise ValueError
            with sqlite3.connect(dbfile) as db:
                self.handle_data(db,data)
        except (ValueError,TypeError,KeyError):
            self.send({},400)

    def handle_data(self,db,data):
        sid=SimpleCookie(self.headers.get('Cookie','')).get('sid')
        token=sid.value if sid else ''
        if self.path in ['/signup','/login']:
            name=str(data['name']).strip().casefold()
            password=str(data['password'])
            if not 2<=len(name)<=40 or not 8<=len(password)<=256:
                return self.send({},400)
            row=db.execute('SELECT salt,password FROM users WHERE name=?',(name,)).fetchone()
            salt=row[0] if row else secrets.token_bytes(16)
            digest=hashlib.pbkdf2_hmac('sha256',password.encode(),salt,600000)
            if self.path=='/signup':
                try:
                    db.execute('INSERT INTO users VALUES(?,?,?)',(name,salt,digest))
                except sqlite3.IntegrityError:
                    return self.send({},409)
            elif not row or not hmac.compare_digest(row[1],digest):
                return self.send({},401)
            token=secrets.token_urlsafe(32)
            db.execute('INSERT INTO sessions VALUES(?,?,?)',(token,name,time.time()+43200))
            return self.send({},cookie=token)
        if self.path=='/logout':
            db.execute('DELETE FROM sessions WHERE token=?',(token,))
            return self.send({},cookie='')
        row=db.execute('SELECT name FROM sessions WHERE token=? AND expires>?',(token,time.time())).fetchone()
        if not row:
            return self.send({},401)
        name=row[0]
        if self.path=='/save':
            key=data['key']
            if key not in ['profile','plan']:
                from datetime import date
                if date.fromisoformat(key).isoformat()!=key:
                    raise ValueError
            if not isinstance(data['value'],dict):
                raise ValueError
            db.execute('INSERT OR REPLACE INTO entries VALUES(?,?,?)',(name,key,json.dumps(data['value'])))
        elif self.path!='/data':
            return self.send({},404)
        db.commit()
        entries={k:json.loads(v) for k,v in db.execute('SELECT key,body FROM entries WHERE name=?',(name,))}
        self.send(dict(name=name,entries=entries))

if __name__=='__main__':
    print('Open http://127.0.0.1:8765',flush=True)
    ThreadingHTTPServer(('127.0.0.1',8765),Handler).serve_forever()
