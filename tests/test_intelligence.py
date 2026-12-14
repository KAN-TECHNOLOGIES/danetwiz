import json
from intelligence import init_intelligence_db, record_scan, dashboard_snapshot, create_investigation, update_investigation


def sample(ip='192.168.1.10', mac='aa:bb:cc:dd:ee:ff', ports=None):
    return {'lan': {'subnet':'192.168.1.0/24','devices_online':1,'devices':[{'ip':ip,'mac':mac,'vendor':'Lab Vendor','hostname':'lab-host','os_guess':'Linux','ports':ports or []}]},
            'gateway':{'ip':'192.168.1.1','ping_ms':2.0},'internet':{'ping_ms':20.0},'dns':{'system_ms':5.0}}


def security(findings=None):
    findings=findings or []
    counts={x:0 for x in ('critical','high','medium','low','info')}
    for f in findings: counts[f['severity']]+=1
    return {'finding_count':len(findings),'severity_counts':counts,'findings':findings}


def test_profiles_and_new_device_event(tmp_path):
    db=tmp_path/'banet.sqlite3'; init_intelligence_db(db)
    result=record_scan(db,sample(),security())
    assert result['device_count']==1
    dash=dashboard_snapshot(db,[])
    assert dash['device_count']==0
    assert len(dash['profiles'])==1
    assert any(e['event_type']=='new_device' for e in dash['events'])


def test_port_change_event(tmp_path):
    db=tmp_path/'banet.sqlite3'; init_intelligence_db(db)
    record_scan(db,sample(),security())
    record_scan(db,sample(ports=[{'port':22,'proto':'tcp','service':'ssh'}]),security())
    dash=dashboard_snapshot(db,[])
    assert any(e['event_type']=='port_change' for e in dash['events'])


def test_investigation_actions(tmp_path):
    db=tmp_path/'banet.sqlite3'; init_intelligence_db(db)
    ident=create_investigation(db,'Test case','192.168.1.10','Review device')
    assert update_investigation(db,ident,'in_progress','Reviewed vendor guidance')
    dash=dashboard_snapshot(db,[])
    assert dash['investigations'][0]['status']=='in_progress'
    assert dash['investigations'][0]['actions'][0]['action']=='Reviewed vendor guidance'


def test_dashboard_uses_latest_persisted_scan_after_restart(tmp_path):
    import sqlite3
    db=tmp_path/'danet.sqlite3'
    init_intelligence_db(db)
    with sqlite3.connect(db) as conn:
        conn.execute("""CREATE TABLE scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            data_json TEXT NOT NULL,
            diagnosis_json TEXT NOT NULL,
            security_json TEXT NOT NULL
        )""")
        payload=sample()
        sec=security([{'severity':'high','title':'Test exposure','ip':'192.168.1.10','evidence':'test'}])
        conn.execute("INSERT INTO scans(data_json,diagnosis_json,security_json) VALUES(?,?,?)",
                     (json.dumps(payload),json.dumps({'key':'test'}),json.dumps(sec)))
    record_scan(db,payload,sec,scan_id=1)

    dash=dashboard_snapshot(db,[])
    assert dash['has_scan'] is True
    assert dash['device_count']==1
    assert dash['subnet']=='192.168.1.0/24'
    assert dash['finding_count']==1
    assert dash['profiles'][0]['ip']=='192.168.1.10'
