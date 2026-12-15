import tempfile,shutil,os,sys,threading,http.client,json
with tempfile.TemporaryDirectory() as tmp:
 for file in ['app.py','index.html']: shutil.copy(file,tmp)
 sys.path.insert(0,tmp)
 import app
 server=app.ThreadingHTTPServer(('127.0.0.1',0),app.Handler)
 threading.Thread(target=server.serve_forever,daemon=True).start()
 cookie=''
 def call(path,data=None,status=200):
    global cookie
    c=http.client.HTTPConnection(*server.server_address,timeout=3)
    c.request('GET' if data is None else 'POST',path,json.dumps(data),{'Content-Type':'application/json','Cookie':cookie})
    r=c.getresponse()
    cookie=r.getheader('Set-Cookie',cookie).split(';')[0]
    assert r.status==status,(path,r.status)
    return r.read()
 cred=dict(name='Demo',password='Demo1234')
 call('/signup',cred)
 call('/logout',{})
 call('/login',cred)
 for route in ['/','/profile','/log','/plan','/history','/login','/signup','/log?date=2026-12-16']:assert b'Setbook' in call(route)
 assert json.loads(call('/data',{}))['name']=='demo'
 day='2026-12-16'
 profile=dict(nickname='Demo',coach='',sessions='',level='1',goal='2',start='',end='')
 workout=dict(warm=[dict(name='Walking',minutes='5')],main=[dict(name='Row',sets=[dict(reps='8',kg='5',rest='60'),{},{},{}])],cool=[])
 for key,value in [('profile',profile),('plan',dict(days=[day])),(day,workout)]:
    call('/save',dict(key=key,value=value))
 call('/logout',{})
 call('/data',{},401)
 call('/login',cred)
 saved=json.loads(call('/data',{}))['entries']
 assert saved[day]==workout and saved['profile']==profile and saved['plan']['days']==[day]
 call("/signup",dict(name="other",password="weakpass"),422)
 call("/save",dict(key="plan",value={"days":["bad"]}),400)
 for i in range(5):call("/login",dict(name="Demo",password="Wrong123"),401)
 call("/login",cred,429)
 server.shutdown()
