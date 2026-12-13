"""TRANSJAMOR Sync LAB — isolated staging PostgreSQL ONLY; NEVER deploy on production."""
import os, hmac, hashlib, json, secrets
from urllib.parse import urlsplit,unquote
from flask import Flask,request,jsonify
import psycopg

app=Flask(__name__)
app.config['MAX_CONTENT_LENGTH']=9*1024*1024
KEY=os.getenv('STAGING_API_KEY','')
URL=os.getenv('DATABASE_URL','')
FLAG=os.getenv('STAGING_CONFIRM','')
EMPTY={'clients':[],'reservations':[],'drivers':[],'vehicles':[],'partners':[], 'clientCounter':0,'partnerCounter':0,'reservationCounters':{},'partnerOrderCounters':{}}

def safety():
    p=urlsplit(URL)
    if FLAG!='ISOLATED_TEST_DATABASE_ONLY':raise RuntimeError('STAGING_CONFIRM não autorizado.')
    if p.scheme not in ('postgresql','postgres') or not p.hostname or not p.path:raise RuntimeError('DATABASE_URL PostgreSQL staging obrigatória.')
    db=unquote(p.path[1:]).lower()
    if not any(w in db for w in ('test','staging','sandbox','teste')):raise RuntimeError('Nome da base deve incluir test/staging/teste/sandbox.')
    if not KEY or len(KEY)<32:raise RuntimeError('STAGING_API_KEY deve ter >=32 caracteres.')

safety()
def dbconn():return psycopg.connect(URL,connect_timeout=8)

def initialize():
    # Distinct table names, never touch production tables or user accounts.
    with dbconn() as db:
        with db.cursor() as c:
            c.execute("SELECT table_name FROM information_schema.tables WHERE table_schema='public' AND table_type='BASE TABLE'")
            foreign_tables=[name for (name,) in c.fetchall() if not name.startswith('offline_sync_lab_')]
            if foreign_tables:raise RuntimeError('A base nao esta vazia/isolda. Encontradas tabelas alheias ao laboratorio; recusado iniciar.')
            c.execute('CREATE TABLE IF NOT EXISTS offline_sync_lab_meta (id integer primary key check(id=1), instance_id text not null)')
            c.execute('CREATE TABLE IF NOT EXISTS offline_sync_lab_state (id integer primary key check(id=1), revision bigint not null, data jsonb not null)')
            c.execute('CREATE TABLE IF NOT EXISTS offline_sync_lab_receipts (request_id text primary key, revision bigint not null, digest text not null)')
            c.execute('INSERT INTO offline_sync_lab_meta VALUES (1,%s) ON CONFLICT(id) DO NOTHING',(secrets.token_hex(16),))
            c.execute('INSERT INTO offline_sync_lab_state VALUES (1,1,%s::jsonb) ON CONFLICT(id) DO NOTHING',(json.dumps(EMPTY),))
initialize()

def authorized():
    supplied=request.headers.get('X-Staging-Key','')
    return bool(supplied and hmac.compare_digest(supplied,KEY))
def state_row(c,lock=False):
    c.execute('SELECT revision,data FROM offline_sync_lab_state WHERE id=1 '+('FOR UPDATE' if lock else ''))
    return c.fetchone()
def instance(c):
    c.execute('SELECT instance_id FROM offline_sync_lab_meta WHERE id=1')
    return c.fetchone()[0]
def digest(data):return hashlib.sha256(json.dumps(data,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()).hexdigest()
def valid(body):
    data=body.get('data');rev=body.get('base_revision');ident=body.get('instance_id');req=body.get('request_id')
    return (isinstance(data,dict) and all(isinstance(data.get(k),list) for k in ('clients','reservations','drivers','vehicles'))
            and type(rev) is int and rev>=1 and type(ident) is str and len(ident)==32
            and type(req) is str and len(req)==32 and all(ch in '0123456789abcdef' for ch in req))
def proof(body):
    msg='|'.join([body['instance_id'],str(body['base_revision']),body['request_id'],digest(body['data'])])
    return hmac.new(KEY.encode(),msg.encode(),hashlib.sha256).hexdigest()

@app.after_request
def response_headers(r):
    r.headers['Cache-Control']='no-store';r.headers['X-Content-Type-Options']='nosniff'
    return r
@app.get('/health')
def health():return jsonify(service='transjamor-staging',status='ok')
@app.get('/api/staging/state')
def state():
    if not authorized():return jsonify(error='Chave de staging inválida.'),401
    with dbconn() as db:
        with db.cursor() as c:
            rev,data=state_row(c); ident=instance(c)
    return jsonify(environment='transjamor-staging',instance_id=ident,revision=rev,data=data)

@app.post('/api/staging/preview')
def preview():
    if not authorized():return jsonify(error='Chave inválida'),401
    body=request.get_json(silent=True) or {}
    if not valid(body):return jsonify(error='Pacote inválido ou revisão em falta.'),400
    with dbconn() as db:
        with db.cursor() as c:
            rev,_=state_row(c); ident=instance(c)
    if body['instance_id']!=ident:return jsonify(error='Base de STAGING diferente. Envio recusado.'),409
    if rev!=body['base_revision']:return jsonify(error='Conflito: o servidor de testes mudou de revisão. Não serão substituídos dados.'),409
    return jsonify(safe=True,revision=rev,proof=proof(body))

@app.post('/api/staging/apply')
def apply():
    if not authorized():return jsonify(error='Chave inválida'),401
    body=request.get_json(silent=True) or {}
    if not valid(body) or not isinstance(body.get('proof'),str) or not hmac.compare_digest(body['proof'],proof(body)):
        return jsonify(error='Envio sem pré-validação válida.'),403
    with dbconn() as db:
        with db.cursor() as c:
            rev, _=state_row(c,True)
            if instance(c)!=body['instance_id']:return jsonify(error='Instância diferente.'),409
            if rev != body['base_revision']:
                return jsonify(error='Conflito: revisão alterada. Nenhum dado aplicado.'),409
            c.execute('SELECT revision,digest FROM offline_sync_lab_receipts WHERE request_id=%s',(body['request_id'],))
            if c.fetchone():return jsonify(error='Pedido já processado.'),409
            newrev=rev+1
            c.execute('UPDATE offline_sync_lab_state SET revision=%s,data=%s::jsonb WHERE id=1',(newrev,json.dumps(body['data'],ensure_ascii=False)))
            c.execute('INSERT INTO offline_sync_lab_receipts(request_id,revision,digest) VALUES(%s,%s,%s)',(body['request_id'],newrev,digest(body['data'])))
    return jsonify(ok=True,revision=newrev,environment='transjamor-staging')
