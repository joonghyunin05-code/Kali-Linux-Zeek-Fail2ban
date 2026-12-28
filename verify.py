from pathlib import Path
import re,sys,json
d=Path(sys.argv[1] if len(sys.argv)>1 else '/run/kz8')
log=(d/'fail.log').read_text()
seq=re.findall(r'\[zk8\]\s+(Ban|Unban) 192\.0\.2\.2\b',log)
events=(d/'events.log').read_text().splitlines()
result={'events':len(events),'decisions':seq,'sequence_ok':len(events)==6 and seq==['Ban','Unban']*2}
print(json.dumps(result,indent=2))
sys.exit(0 if result['sequence_ok'] else 1)
