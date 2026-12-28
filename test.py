from bridge import extract
import json
base={"uid":"C1","note":"Lab::Marker","id.orig_h":"192.0.2.2","id.resp_h":"192.0.2.1","id.resp_p":8088,"proto":"tcp","ts":1000}
cases=[{},{"uid":"C2"},{"ts":800},{"ts":1100},{"note":"Other"},{"id.orig_h":"192.168.201.30"},{"id.resp_h":"10.10.10.40"},{"id.resp_p":22},{"proto":"udp"},{"uid":""}]
for i,c in enumerate(cases):
    assert len(list(extract([json.dumps(base|c)],1000)))==int(i<2)
assert len(list(extract(['bad','[]']+[json.dumps(base)]*2,1000)))==1
print("PASS: 11 checks")
