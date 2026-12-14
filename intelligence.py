from __future__ import annotations
import json, sqlite3, statistics
from datetime import datetime, timezone
from pathlib import Path

SEVERITIES = {"critical": 100, "high": 65, "medium": 35, "low": 15, "info": 3}

def now(): return datetime.now(timezone.utc).isoformat()

class ManagedConnection(sqlite3.Connection):
    def __exit__(self, exc_type, exc, tb):
        try:
            return super().__exit__(exc_type, exc, tb)
        finally:
            self.close()

def connect(db_path):
    db = sqlite3.connect(db_path, timeout=15, factory=ManagedConnection)
    db.row_factory = sqlite3.Row
    return db

def init_intelligence_db(db_path):
    with connect(db_path) as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS device_profiles (
          device_key TEXT PRIMARY KEY, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
          ip TEXT, mac TEXT, hostname TEXT, vendor TEXT, os_guess TEXT, device_json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS device_observations (
          id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER, observed_at TEXT NOT NULL,
          device_key TEXT NOT NULL, ip TEXT, mac TEXT, device_json TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_observations_key_time ON device_observations(device_key, observed_at);
        CREATE TABLE IF NOT EXISTS network_events (
          id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, severity TEXT NOT NULL,
          event_type TEXT NOT NULL, title TEXT NOT NULL, description TEXT NOT NULL,
          device_key TEXT, ip TEXT, evidence_json TEXT NOT NULL DEFAULT '{}', status TEXT NOT NULL DEFAULT 'open'
        );
        CREATE INDEX IF NOT EXISTS idx_events_time ON network_events(created_at);
        CREATE TABLE IF NOT EXISTS network_baselines (
          id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, device_count INTEGER NOT NULL,
          gateway_ping REAL, internet_ping REAL, dns_ms REAL, subnet TEXT
        );
        CREATE TABLE IF NOT EXISTS investigations (
          id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
          title TEXT NOT NULL, target TEXT, status TEXT NOT NULL, summary TEXT NOT NULL,
          evidence_json TEXT NOT NULL DEFAULT '{}', actions_json TEXT NOT NULL DEFAULT '[]'
        );
        CREATE TABLE IF NOT EXISTS threat_indicators (
          indicator TEXT PRIMARY KEY, indicator_type TEXT NOT NULL, source TEXT NOT NULL,
          severity TEXT NOT NULL, description TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        """)

def key_for(d): return (d.get('mac') or d.get('ip') or 'unknown').strip().lower()

def risk_score(security):
    counts = (security or {}).get('severity_counts') or {}
    raw = sum(SEVERITIES.get(k, 0) * int(v or 0) for k, v in counts.items())
    return min(100, raw)

def record_scan(db_path, scan_data, security, scan_id=None):
    ts = now(); lan = scan_data.get('lan') or {}; devices = lan.get('devices') or []
    events = []
    with connect(db_path) as db:
        old = {r['device_key']: dict(r) for r in db.execute('SELECT * FROM device_profiles')}
        seen = set()
        for d in devices:
            key = key_for(d)
            if key == 'unknown': continue
            seen.add(key); previous = old.get(key); payload = json.dumps(d, default=str)
            if not previous:
                events.append(('medium', 'new_device', 'New device detected',
                    f"A previously unseen device appeared at {d.get('ip') or 'unknown IP'} ({d.get('vendor') or 'vendor unknown'}).", key, d.get('ip'), {'device': d}))
                db.execute('INSERT INTO device_profiles VALUES(?,?,?,?,?,?,?,?,?)',
                    (key, ts, ts, d.get('ip'), d.get('mac'), d.get('hostname'), d.get('vendor'), d.get('os_guess'), payload))
            else:
                prior = json.loads(previous['device_json'] or '{}')
                old_ports = {(p.get('port'), p.get('proto','tcp')) for p in prior.get('ports', [])}
                new_ports = {(p.get('port'), p.get('proto','tcp')) for p in d.get('ports', [])}
                if new_ports - old_ports:
                    delta = sorted([f"{p}/{proto}" for p,proto in new_ports-old_ports])
                    events.append(('medium','port_change','New service exposure',f"Newly observed open ports: {', '.join(delta)}",key,d.get('ip'),{'ports':delta}))
                if previous.get('ip') != d.get('ip'):
                    events.append(('info','ip_change','Device IP changed',f"Device address changed from {previous.get('ip')} to {d.get('ip')}.",key,d.get('ip'),{'old_ip':previous.get('ip'),'new_ip':d.get('ip')}))
                db.execute('UPDATE device_profiles SET last_seen=?,ip=?,mac=?,hostname=?,vendor=?,os_guess=?,device_json=? WHERE device_key=?',
                    (ts,d.get('ip'),d.get('mac'),d.get('hostname'),d.get('vendor'),d.get('os_guess'),payload,key))
            db.execute('INSERT INTO device_observations(scan_id,observed_at,device_key,ip,mac,device_json) VALUES(?,?,?,?,?,?)',
                (scan_id,ts,key,d.get('ip'),d.get('mac'),payload))

        for key, prev in old.items():
            if key not in seen:
                events.append(('info','device_not_seen','Previously known device not seen',f"{prev.get('hostname') or prev.get('vendor') or prev.get('ip')} was not observed in this scan. It may be offline or asleep.",key,prev.get('ip'),{}))
        gateway = (scan_data.get('gateway') or {}).get('ping_ms')
        internet = (scan_data.get('internet') or {}).get('ping_ms')
        dns = (scan_data.get('dns') or {}).get('system_ms')
        db.execute('INSERT INTO network_baselines(created_at,device_count,gateway_ping,internet_ping,dns_ms,subnet) VALUES(?,?,?,?,?,?)',
                   (ts,len(devices),gateway,internet,dns,lan.get('subnet')))
        baselines = db.execute('SELECT * FROM network_baselines ORDER BY id DESC LIMIT 20').fetchall()
        if len(baselines) >= 4:
            prior = baselines[1:]
            counts = [r['device_count'] for r in prior]
            median_count = statistics.median(counts) if counts else 0
            if median_count and abs(len(devices)-median_count)/median_count > .30:
                events.append(('medium','device_count_anomaly','Unusual device-count change',f"Current device count {len(devices)} differs by more than 30% from the recent median ({median_count}).",None,None,{'current':len(devices),'baseline_median':median_count}))
            for label, value, field in [('gateway latency',gateway,'gateway_ping'),('internet latency',internet,'internet_ping'),('DNS response time',dns,'dns_ms')]:
                vals=[r[field] for r in prior if r[field] is not None]
                if value is not None and len(vals)>=3:
                    med=statistics.median(vals)
                    if value > max(med*2, med+10):
                        events.append(('medium','latency_anomaly',f'Unusual {label}',f'{label.capitalize()} is {value} ms; recent median is {med:.1f} ms.',None,None,{'current_ms':value,'baseline_median_ms':med}))
        for severity,typ,title,desc,key,ip,evidence in events:
            recent=db.execute("SELECT id FROM network_events WHERE event_type=? AND title=? AND COALESCE(ip,'')=COALESCE(?,'') AND julianday(created_at)>=julianday(?) - (20.0/1440.0) LIMIT 1",(typ,title,ip,ts)).fetchone()
            if not recent:
                db.execute('INSERT INTO network_events(created_at,severity,event_type,title,description,device_key,ip,evidence_json) VALUES(?,?,?,?,?,?,?,?)',
                           (ts,severity,typ,title,desc,key,ip,json.dumps(evidence,default=str)))

        for f in (security or {}).get('findings',[]):
            ip=f.get('ip'); title=f.get('title','Security finding')
            recent=db.execute("SELECT id FROM network_events WHERE event_type='security_finding' AND title=? AND COALESCE(ip,'')=COALESCE(?,'') AND julianday(created_at)>=julianday(?) - (20.0/1440.0) LIMIT 1",(title,ip,ts)).fetchone()
            if not recent:
                db.execute('INSERT INTO network_events(created_at,severity,event_type,title,description,device_key,ip,evidence_json) VALUES(?,?,?,?,?,?,?,?)',
                    (ts,f.get('severity','info'),'security_finding',title,f.get('evidence',''),key_for({'mac':None,'ip':ip}),ip,json.dumps(f,default=str)))
        db.execute('DELETE FROM device_observations WHERE id NOT IN (SELECT id FROM device_observations ORDER BY id DESC LIMIT 5000)')
        db.execute('DELETE FROM network_baselines WHERE id NOT IN (SELECT id FROM network_baselines ORDER BY id DESC LIMIT 200)')
    return {'new_or_changed_events':len(events),'device_count':len(devices)}

def dashboard_snapshot(db_path, scan_history):

    current = {}
    with connect(db_path) as db:
        try:
            row = db.execute("SELECT id,created_at,data_json,diagnosis_json,security_json FROM scans ORDER BY id DESC LIMIT 1").fetchone()
        except sqlite3.OperationalError:
            row = None
        if row:
            current = {"id": row["id"], "created_at": row["created_at"],
                       "data": json.loads(row["data_json"] or "{}"),
                       "result": json.loads(row["diagnosis_json"] or "{}"),
                       "security": json.loads(row["security_json"] or "{}")}
        elif scan_history:
            current = scan_history[-1]
    data=current.get('data') or {}; security=current.get('security') or {}
    lan=data.get('lan') or {}; devices=lan.get('devices') or []
    with connect(db_path) as db:
        profiles=[dict(r) for r in db.execute('SELECT * FROM device_profiles ORDER BY last_seen DESC LIMIT 300')]
        events=[dict(r) for r in db.execute("SELECT * FROM network_events ORDER BY id DESC LIMIT 100")]
        baselines=[dict(r) for r in db.execute('SELECT * FROM network_baselines ORDER BY id DESC LIMIT 30')]
        investigations=[dict(r) for r in db.execute('SELECT * FROM investigations ORDER BY id DESC LIMIT 20')]
    for p in profiles:
        p['device']=json.loads(p.pop('device_json') or '{}')
    for e in events: e['evidence']=json.loads(e.pop('evidence_json') or '{}')
    for i in investigations:
        i['evidence']=json.loads(i.pop('evidence_json') or '{}'); i['actions']=json.loads(i.pop('actions_json') or '[]')
    counts=security.get('severity_counts') or {}
    risk=risk_score(security)
    return {'generated_at':now(),'has_scan':bool(current),'scan_time':current.get('created_at'),
      'subnet':lan.get('subnet'),'device_count':len(devices),'risk_score':risk,'severity_counts':counts,
      'finding_count':security.get('finding_count',0),'gateway':data.get('gateway',{}),'internet':data.get('internet',{}),'dns':data.get('dns',{}),
      'devices':[{**d,'device_key':key_for(d)} for d in devices], 'profiles':profiles,'events':events,'baselines':baselines,
      'investigations':investigations,'findings':security.get('findings',[]),
      'topology':{'gateway':data.get('gateway',{}).get('ip'),'subnet':lan.get('subnet'),'devices':[{'ip':d.get('ip'),'mac':d.get('mac'),'hostname':d.get('hostname'),'vendor':d.get('vendor'),'ports':d.get('ports',[])} for d in devices]}}

def create_investigation(db_path, title, target, summary, evidence=None):
    ts=now()
    with connect(db_path) as db:
        cur=db.execute('INSERT INTO investigations(created_at,updated_at,title,target,status,summary,evidence_json) VALUES(?,?,?,?,?,?,?)',
          (ts,ts,title[:180],target[:180], 'open',summary[:4000],json.dumps(evidence or {},default=str)))
        return cur.lastrowid

def update_investigation(db_path, ident, status=None, action=None, evidence=None):
    with connect(db_path) as db:
        row=db.execute('SELECT * FROM investigations WHERE id=?',(ident,)).fetchone()
        if not row: return False
        actions=json.loads(row['actions_json'] or '[]')
        if action: actions.append({'at':now(),'action':str(action)[:2000]})
        ev=json.loads(row['evidence_json'] or '{}'); ev.update(evidence or {})
        db.execute('UPDATE investigations SET updated_at=?,status=?,actions_json=?,evidence_json=? WHERE id=?',
          (now(),status or row['status'],json.dumps(actions),json.dumps(ev),ident))
        return True
