#!/usr/bin/env python3
"""Cloud operator: detects page changes, never writes unreviewed legal summaries."""
import json, hashlib, urllib.request, urllib.parse, pathlib, os
from html.parser import HTMLParser
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor
P=pathlib.Path(__file__).resolve().parent
def sha(data): return hashlib.sha256(data).hexdigest()
def write(path,data):
    temp=path.with_suffix(".tmp")
    temp.write_bytes(data);temp.replace(path)
def dump(data): return (json.dumps(data,ensure_ascii=False,indent=2)+"\n").encode()
def manifest(pack):
    b=(P/"knowledge.json").read_bytes()
    write(P/"manifest.json",dump({"schema":1,"revision":pack["revision"],"file":"knowledge.json","sha256":sha(b)}))
class Text(HTMLParser):
    def __init__(self): super().__init__();self.parts=[];self.skip=0
    def handle_starttag(self,tag,attrs):
        if tag in {"script","style"}: self.skip+=1
    def handle_endtag(self,tag):
        if tag in {"script","style"} and self.skip: self.skip-=1
    def handle_data(self,data):
        if not self.skip and data.strip(): self.parts.append(" ".join(data.split()))
def fetch(card):
    url=card["url"]; origin=urllib.parse.urlsplit(url)
    class Redirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,req,fp,code,msg,headers,newurl):
            u=urllib.parse.urlsplit(newurl)
            if u.scheme!="https" or u.hostname!=origin.hostname: raise ValueError("Host distinto")
            return super().redirect_request(req,fp,code,msg,headers,newurl)
    try:
        req=urllib.request.Request(url,headers={"User-Agent":"MAGHREBI Source Monitor/1.0"})
        with urllib.request.build_opener(Redirect()).open(req,timeout=15) as r:
            raw=r.read(3_000_001)
            if len(raw)>3_000_000: raise ValueError("Límite")
            # MAGHREBI_MONITOR_V2: also monitor official PDF bytes.
            if raw.startswith(b"%PDF-"):
                return {"sha256":sha(raw),"state":"ok"}
            parser=Text();parser.feed(raw.decode(r.headers.get_content_charset() or "utf-8",errors="replace"))
        if len(" ".join(parser.parts))<150: raise ValueError("Texto insuficiente")
        return {"sha256":sha(" ".join(parser.parts).encode()),"state":"ok"}
    except Exception as exc:
        # MAGHREBI_MONITOR_V3: public safe diagnostic, no response body or tokens.
        return {"state":"unavailable","reason":type(exc).__name__+(" HTTP "+str(exc.code) if isinstance(getattr(exc,"code",None),int) else "")}
def main():
    pack=json.loads((P/"knowledge.json").read_text())
    old=json.loads((P/"monitor.json").read_text()) if (P/"monitor.json").exists() else {}
    records={}
    changed=False
    with ThreadPoolExecutor(max_workers=3) as pool:
        for c,res in zip(pack["cards"],pool.map(fetch,pack["cards"])):
            prior=old.get(c["id"],{})
            previous=prior.get("sha256")
            fingerprint=res.get("sha256")
            if fingerprint and previous and previous!=fingerprint and c["state"]!="pending_review":
                c["state"]="pending_review";changed=True
            misses=0 if fingerprint else int(prior.get("failures",0))+1
            if misses>=3 and c["state"]!="pending_review":
                c["state"]="pending_review";changed=True
            records[c["id"]]={"sha256":fingerprint or previous,"state":res["state"],"failures":misses,"reason":res.get("reason"),"checked":datetime.now(timezone.utc).isoformat(),"review":c["state"]}
    if changed:
        pack["revision"]+=1
        write(P/"knowledge.json",dump(pack))
    manifest(pack)
    write(P/"monitor.json",dump(records))
    print("Revisión",pack["revision"],"· fichas pendientes:",sum(c["state"]=="pending_review" for c in pack["cards"]))
if __name__=="__main__": main()
