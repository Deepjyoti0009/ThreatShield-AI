"""
AI Security Threat Monitoring Agent
Run: python server.py
Then open: http://localhost:5000
"""
import os, json, random, re
from datetime import datetime, timedelta
from flask import Flask, request, jsonify, make_response, send_file

app = Flask(__name__)
app.secret_key = "threatai-2024"

# ── In-Memory Store ───────────────────────────────────────────────────────────
class DB:
    def __init__(self):
        self._id = 0
        self.users = {}
        self.sessions = {}
        self.alerts = []

    def uid(self):
        self._id += 1
        return self._id

db = DB()

# ── AI Engine ─────────────────────────────────────────────────────────────────
LABELS = {
    "brute_force": "Brute Force Attack",
    "sql_injection": "SQL Injection",
    "ddos": "DDoS Attack",
    "privilege_escalation": "Privilege Escalation",
    "malware": "Malware / Ransomware",
    "data_exfiltration": "Data Exfiltration",
    "unauthorized_access": "Unauthorized Access",
    "suspicious_activity": "Suspicious Activity",
}
ANALYSES = {
    "brute_force": "An automated brute force attack was detected with a high volume of failed login attempts. The attacker is systematically trying to guess passwords to gain unauthorized access. If one attempt succeeds, full account compromise is likely.",
    "sql_injection": "A SQL injection attack was detected targeting your web application. The attacker is inserting malicious SQL code to manipulate the database — potentially reading, modifying, or deleting sensitive data without authorization.",
    "ddos": "A Distributed Denial of Service attack is flooding your infrastructure with abnormal traffic. The goal is to exhaust server resources and make services unavailable. Immediate mitigation is required to restore normal operations.",
    "privilege_escalation": "An actor is attempting to gain elevated system privileges beyond their authorized access level. This could allow them to access sensitive data, disable security controls, or fully compromise the affected system.",
    "malware": "Malicious software activity was detected on a host system. This could be ransomware encrypting files, a remote access trojan, or credential-stealing malware. Immediate isolation is critical to prevent spread.",
    "data_exfiltration": "A large volume of sensitive data is being transferred to an unauthorized destination. This indicates either an insider threat or a compromised account being used to steal valuable data from your organization.",
    "unauthorized_access": "An entity without proper authorization is attempting to access restricted system resources. This could indicate compromised credentials or an active attacker probing and testing access to your systems.",
    "suspicious_activity": "Anomalous behavior was detected that deviates from normal patterns. While the exact threat level is uncertain, this warrants immediate investigation to determine if it represents a genuine security risk.",
}
STEPS = {
    "brute_force": ["Block source IP in firewall immediately", "Enable account lockout after 5 failed attempts", "Enforce MFA on all accounts", "Audit accounts for unauthorized access"],
    "sql_injection": ["Block attacking IP in WAF", "Use parameterized queries — never raw SQL", "Audit database for unauthorized changes", "Patch the vulnerable endpoint"],
    "ddos": ["Activate rate limiting and DDoS mitigation", "Contact ISP for upstream traffic filtering", "Enable CDN to absorb traffic", "Scale infrastructure if needed"],
    "privilege_escalation": ["Isolate affected system immediately", "Revoke all credentials on host", "Audit all privilege assignments", "Review admin and sudo access logs"],
    "malware": ["Isolate affected host from network NOW", "Run full malware scan", "Preserve forensic image", "Reset all credentials on the system"],
    "data_exfiltration": ["Revoke access for the involved account", "Audit exactly what data was transferred", "Notify Data Protection Officer", "Enable DLP to block future transfers"],
    "unauthorized_access": ["Review and update access control lists", "Audit firewall rules", "Notify system owner immediately", "Enable enhanced logging"],
    "suspicious_activity": ["Monitor for additional related events", "Review all logs from same source", "Verify intent with account owner", "Document pattern for future analysis"],
}

def classify(desc):
    d = desc.lower()
    nums = [int(x) for x in re.findall(r'\d+', d)]
    mx = max(nums) if nums else 0
    if any(w in d for w in ["failed login","failed ssh","failed password","brute","login attempt","auth fail","failed attempt"]):
        return "brute_force", ("Critical" if mx>100 else "High" if mx>10 else "Medium"), 5
    if any(w in d for w in ["sql injection","sqlmap","union select","1=1","or '1'","xss"]):
        return "sql_injection", "High", 5
    if any(w in d for w in ["ddos","syn flood","packets/sec","denial of service","flood"]):
        return "ddos", "Critical", 8
    if any(w in d for w in ["privilege","escalat","lsass","sedebu","mimikatz","credential dump"]):
        return "privilege_escalation", "Critical", 10
    if any(w in d for w in ["malware","ransomware","powershell","encoded","virus","trojan","payload"]):
        return "malware", "Critical", 5
    if any(w in d for w in ["exfil","pii","salary"]) or (any(w in d for w in ["usb","external","download"]) and any(w in d for w in ["gb","tb","3am","4am","unusual"])):
        return "data_exfiltration", "High", 20
    if any(w in d for w in ["unauthorized","blocked","denied","forbidden"]):
        return "unauthorized_access", "Medium", 30
    if any(w in d for w in ["scan complete","0 threats","antivirus","no threats"]):
        return "suspicious_activity", "Low", 92
    return "suspicious_activity", "Medium", 45

def analyze(log_type, source_ip, desc, raw=""):
    key = os.environ.get("ANTHROPIC_API_KEY","")
    if key.startswith("sk-ant"):
        try:
            import urllib.request
            prompt = (f"Analyze this security event. Respond ONLY with valid JSON.\n"
                f"Log: {log_type}, IP: {source_ip}, Desc: {desc}\n"
                '{"severity":"Critical|High|Medium|Low","threatType":"brute_force|sql_injection|ddos|privilege_escalation|malware|data_exfiltration|unauthorized_access|suspicious_activity","aiAnalysis":"2-3 sentences","remediationSteps":["step1","step2","step3"],"falsePositiveScore":20}')
            body = json.dumps({"model":"claude-sonnet-4-20250514","max_tokens":400,"messages":[{"role":"user","content":prompt}]}).encode()
            req = urllib.request.Request("https://api.anthropic.com/v1/messages",data=body,
                headers={"Content-Type":"application/json","x-api-key":key,"anthropic-version":"2023-06-01"})
            with urllib.request.urlopen(req,timeout=15) as r:
                data = json.loads(r.read())
            p = json.loads(data["content"][0]["text"].replace("```json","").replace("```","").strip())
            t = p.get("threatType","suspicious_activity")
            return {"severity":p.get("severity","Medium"),"threatType":t,"label":LABELS.get(t,t),
                    "analysis":p.get("aiAnalysis",""),"steps":p.get("remediationSteps",[]),"fp":int(p.get("falsePositiveScore",20)),"mode":"Claude AI"}
        except Exception as e:
            print(f"  [AI] Fallback: {e}")
    t, sev, fp = classify(desc)
    return {"severity":sev,"threatType":t,"label":LABELS[t],"analysis":ANALYSES[t],"steps":STEPS[t],"fp":fp,"mode":"Rule-Based"}

# ── Sample Data ───────────────────────────────────────────────────────────────
SAMPLES = [
    ("authentication","185.220.101.34","847 failed SSH login attempts in 4 minutes. Usernames: root, admin, oracle. Geographic anomaly detected."),
    ("authentication","185.220.101.34","Successful login for svc_backup after 847 failed attempts. Admin on 14 servers. No MFA triggered."),
    ("suspicious_activity","185.220.101.34","svc_backup spawned encoded PowerShell after login. LSASS memory read attempt detected 2 seconds later."),
    ("access_control","10.0.1.50","User john.smith downloaded 4.7GB to external USB at 04:00AM. Files include customer PII and salary data."),
    ("network","203.0.113.42","SQL injection via sqlmap. 234 malicious requests in 60 seconds. DB error messages returned in 18 responses."),
    ("system_event","127.0.0.1","Nightly antivirus scan complete. 124,832 files scanned. 0 threats found. All definitions current."),
    ("suspicious_activity","10.0.2.47","explorer.exe invoked SeDebugPrivilege then read LSASS memory. Matches credential dumping pattern."),
    ("network","Multiple","DDoS flood: 50,000 SYN packets/sec from 847 IPs targeting port 443. Connection table 94% full."),
]

# ── Auth helpers ──────────────────────────────────────────────────────────────
def get_user():
    token = request.cookies.get("session","")
    username = db.sessions.get(token)
    return db.users.get(username) if username else None

def need_auth():
    u = get_user()
    if not u:
        return jsonify({"error":"not authenticated"}), 401
    return u

# ── Routes ────────────────────────────────────────────────────────────────────
@app.route("/")
def index():
    return send_file("index.html")

@app.route("/api/login", methods=["POST"])
def login():
    d = request.get_json() or {}
    username = d.get("username","").strip()
    if not username or d.get("password") != "demo1234":
        return jsonify({"error":"Invalid credentials. Password: demo1234"}), 401
    if username not in db.users:
        db.users[username] = {"id": len(db.users)+1, "username": username}
    token = "%030x" % random.randrange(16**30)
    db.sessions[token] = username
    resp = make_response(jsonify({"ok":True,"user":db.users[username]}))
    resp.set_cookie("session",token,httponly=True,samesite="Lax",max_age=86400*7)
    return resp

@app.route("/api/logout", methods=["POST"])
def logout():
    token = request.cookies.get("session","")
    db.sessions.pop(token,None)
    resp = make_response(jsonify({"ok":True}))
    resp.delete_cookie("session")
    return resp

@app.route("/api/me")
def me():
    u = get_user()
    return jsonify(u) if u else (jsonify({"error":"not authenticated"}),401)

@app.route("/api/alerts")
def get_alerts():
    r = need_auth()
    if isinstance(r,tuple): return r
    u = r
    results = [a for a in db.alerts if a["userId"]==u["id"]]
    for k,cast in [("severity",str),("threatType",str)]:
        if request.args.get(k): results=[a for a in results if a[k]==request.args[k]]
    if "isResolved" in request.args:
        v = request.args["isResolved"]=="true"
        results=[a for a in results if a["isResolved"]==v]
    if "isFalsePositive" in request.args:
        v = request.args["isFalsePositive"]=="true"
        results=[a for a in results if a["isFalsePositive"]==v]
    return jsonify(results)

@app.route("/api/alerts/<int:aid>", methods=["PATCH"])
def patch_alert(aid):
    r = need_auth()
    if isinstance(r,tuple): return r
    u = r
    d = request.get_json() or {}
    for a in db.alerts:
        if a["id"]==aid and a["userId"]==u["id"]:
            for k in ("isResolved","isFalsePositive","escalationLevel"):
                if k in d: a[k]=d[k]
            return jsonify(a)
    return jsonify({"error":"not found"}),404

@app.route("/api/logs", methods=["POST"])
def create_log():
    r = need_auth()
    if isinstance(r,tuple): return r
    u = r
    d = request.get_json() or {}
    if not d.get("sourceIp") or not d.get("eventDescription"):
        return jsonify({"error":"sourceIp and eventDescription required"}),400
    res = analyze(d.get("logType","suspicious_activity"),d.get("sourceIp"),d.get("eventDescription"),d.get("rawContent",""))
    alert = {"id":db.uid(),"userId":u["id"],"logType":d.get("logType"),"sourceIp":d.get("sourceIp"),
             "eventDescription":d.get("eventDescription"),"severity":res["severity"],"threatType":res["threatType"],
             "label":res["label"],"aiAnalysis":res["analysis"],"remediationSteps":res["steps"],
             "falsePositiveScore":res["fp"],"mode":res["mode"],"isResolved":False,
             "isFalsePositive":res["fp"]>70,"escalationLevel":0,"createdAt":datetime.now().isoformat()}
    db.alerts.insert(0,alert)
    return jsonify({"alert":alert})

@app.route("/api/seed", methods=["POST"])
def seed():
    r = need_auth()
    if isinstance(r,tuple): return r
    u = r
    db.alerts = [a for a in db.alerts if a["userId"]!=u["id"]]
    for log_type,ip,desc in SAMPLES:
        res = analyze(log_type,ip,desc)
        days = random.uniform(0,3)
        ts = (datetime.now()-timedelta(days=days)).isoformat()
        db.alerts.append({"id":db.uid(),"userId":u["id"],"logType":log_type,"sourceIp":ip,
            "eventDescription":desc,"severity":res["severity"],"threatType":res["threatType"],
            "label":res["label"],"aiAnalysis":res["analysis"],"remediationSteps":res["steps"],
            "falsePositiveScore":res["fp"],"mode":res["mode"],"isResolved":False,
            "isFalsePositive":res["fp"]>70,"escalationLevel":0,"createdAt":ts})
    db.alerts.sort(key=lambda a:a["createdAt"],reverse=True)
    return jsonify({"created":len(SAMPLES)})

@app.route("/api/analytics/summary")
def summary():
    r = need_auth()
    if isinstance(r,tuple): return r
    u = r
    all_a = [a for a in db.alerts if a["userId"]==u["id"]]
    bd = {}
    for a in all_a: bd[a["threatType"]]=bd.get(a["threatType"],0)+1
    return jsonify({"totalAlerts":len(all_a),"criticalCount":sum(1 for a in all_a if a["severity"]=="Critical"),
        "highCount":sum(1 for a in all_a if a["severity"]=="High"),"mediumCount":sum(1 for a in all_a if a["severity"]=="Medium"),
        "lowCount":sum(1 for a in all_a if a["severity"]=="Low"),"resolvedCount":sum(1 for a in all_a if a["isResolved"]),
        "falsePositiveCount":sum(1 for a in all_a if a["isFalsePositive"]),"breakdown":bd})

@app.route("/api/analytics/timeline")
def timeline():
    r = need_auth()
    if isinstance(r,tuple): return r
    u = r
    days = int(request.args.get("days",7))
    since = datetime.now()-timedelta(days=days)
    alerts = [a for a in db.alerts if a["userId"]==u["id"] and datetime.fromisoformat(a["createdAt"])>=since]
    dm = {}
    for a in alerts:
        d = a["createdAt"][:10]
        if d not in dm: dm[d]={}
        dm[d][a["severity"]]=dm[d].get(a["severity"],0)+1
    result=[]
    for date,sevs in sorted(dm.items()):
        for sev,count in sevs.items():
            result.append({"date":date,"severity":sev,"count":count})
    return jsonify(result)

if __name__ == "__main__":
    print("\n  ==========================================")
    print("   AI Security Threat Monitor")
    print("  ==========================================")
    print("   URL:      http://localhost:5000")
    print("   Login:    username=admin  password=demo1234")
    print("   Stop:     Ctrl+C")
    print("")
    app.run(host="0.0.0.0", port=5000, debug=False)
