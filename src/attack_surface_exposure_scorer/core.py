"""Core logic: Attack Surface Exposure Scorer."""
ADMIN={22:"SSH",3389:"RDP",23:"Telnet",445:"SMB",5900:"VNC",5985:"WinRM"}
PLAINTEXT={21:"FTP",23:"Telnet",80:"HTTP",110:"POP3",143:"IMAP"}
DB={3306:"MySQL",5432:"PostgreSQL",1433:"MSSQL",27017:"MongoDB",6379:"Redis",9200:"Elasticsearch"}
def analyze(services):
    findings=[]; score=0
    for s in services:
        if not s.get("internet_facing",True): continue
        port=int(s.get("port",0)); host=s.get("host","")
        if port in ADMIN: score+=20; findings.append({"host":host,"port":port,"issue":f"Admin service {ADMIN[port]} internet-facing","severity":"high"})
        if port in PLAINTEXT: score+=15; findings.append({"host":host,"port":port,"issue":f"Plaintext protocol {PLAINTEXT[port]}","severity":"high"})
        if port in DB: score+=25; findings.append({"host":host,"port":port,"issue":f"Database {DB[port]} internet-facing","severity":"critical"})
        if s.get("eol"): score+=15; findings.append({"host":host,"port":port,"issue":"End-of-life software","severity":"high"})
    score=min(100,score)
    return {"services_reviewed":len(services),"exposure_score":score,
            "level":"critical" if score>=60 else "high" if score>=35 else "medium" if score>=15 else "low",
            "findings":findings}
