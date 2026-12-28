import json,sys,time,math

def extract(lines,now):
    seen=set()
    for line in lines:
        try:
            r=json.loads(line)
            if not isinstance(r,dict): continue
            t=r['ts']
            if type(t) not in (int,float) or not math.isfinite(t) or not -2 <= now-t <= 90: continue
            if (r.get("note"),r.get("id.orig_h"),r.get("id.resp_h"),r.get("id.resp_p"),r.get("proto")) != ("Lab::Marker","192.0.2.2","192.0.2.1",8088,"tcp"): continue
            uid=r["uid"]
            if not isinstance(uid,str) or not uid or uid in seen: continue
            seen.add(uid)
            yield time.strftime("%Y-%m-%d %H:%M:%S",time.localtime(t))+" ZK8 src=192.0.2.2"
        except (ValueError,KeyError,OverflowError): continue

if __name__=="__main__":
    for entry in extract(sys.stdin,time.time()): print(entry)
