import os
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

from datetime import date
from threading import Lock
import re

attempts = {}
lock = Lock()

def require(condition):
    if not condition:
        raise ValueError

def valid_date(value):
    return date.fromisoformat(value).isoformat() == value

def number(value, minimum=0, integer=False):
    require(isinstance(value, str) and len(value) <= 20)
    require(float(value) >= minimum and float(value) < float("inf"))
    if integer:
        require(float(value).is_integer())

def validate(key, data):
    if key == "profile":
        require(set(data) == {"nickname","coach","sessions","level","goal","start","end"})
        require(all(isinstance(v,str) for v in data.values()))
        require(data["nickname"].strip() and len(data["nickname"]) <= 60 and len(data["coach"]) <= 60)
        require(data["level"] in ["0","1","2"] and data["goal"] in ["0","1","2","3","4"])
        if data["sessions"]:
            number(data["sessions"],integer=True)
        for field in ["start","end"]:
            require(not data[field] or valid_date(data[field]))
        require(not data["end"] or data["start"] <= data["end"])
    elif key == "plan":
        days = data["days"]
        require(set(data)=={"days"} and isinstance(days,list) and all(map(valid_date,days)))
        require(len(set(days))==len(days))
    else:
        require(set(data)=={"warm","main","cool"} and any(data.values()))
        for phase,items in data.items():
            require(isinstance(items,list))
            for item in items:
                require(isinstance(item,dict) and isinstance(item["name"],str))
                require(item["name"].strip() and len(item["name"])<=300)
                if phase!="main":
                    require(set(item)<={"name","minutes","notes"})
                    number(item["minutes"],0.1)
                    notes=item.get("notes","")
                    require(isinstance(notes,str) and len(notes)<=300)
                    continue
                require(set(item)=={"name","sets"} and isinstance(item["sets"],list))
                filled=False
                for entry in item["sets"]:
                    require(isinstance(entry,dict) and set(entry)<={"kg","reps","rest"})
                    require(all(isinstance(v,str) for v in entry.values()))
                    if any(entry.values()):
                        number(entry["reps"],1,True)
                        filled=True
                        for field in ["kg","rest"]:
                            if entry.get(field):
                                number(entry[field],integer=field=="rest")
                require(filled)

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
            require(isinstance(data['name'],str) and isinstance(data['password'],str))
            name=str(data['name']).strip().casefold()
            password=str(data['password'])
            if not 2<=len(name)<=40 or not 8<=len(password)<=256:
                return self.send({},400)
            if self.path=='/signup':
                if not re.search('[A-Z]',password) or not re.search('[0-9]',password):
                    return self.send({},422)
            else:
                with lock:
                    now=time.monotonic()
                    ip=self.client_address[0]
                    recent=[stamp for stamp in attempts.get(ip,[]) if now-stamp<60]
                    if len(recent)>=5:
                        return self.send({},429)
                    attempts[ip]=recent+[now]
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
            if self.path=='/login':
                with lock:
                    attempts.pop(ip,None)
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
            validate(key,data['value'])
            db.execute('INSERT OR REPLACE INTO entries VALUES(?,?,?)',(name,key,json.dumps(data['value'])))
        elif self.path!='/data':
            return self.send({},404)
        db.commit()
        entries={k:json.loads(v) for k,v in db.execute('SELECT key,body FROM entries WHERE name=?',(name,))}
        self.send(dict(name=name,entries=entries))

if __name__=='__main__':
    port = int(os.environ.get('SETBOOK_PORT', '8766'))
    server = ThreadingHTTPServer(('127.0.0.1', port), Handler)
    print(f'Open http://127.0.0.1:{port}', flush=True)
    server.serve_forever()
