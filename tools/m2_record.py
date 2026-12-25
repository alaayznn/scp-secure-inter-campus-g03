from pathlib import Path
from datetime import datetime,timezone
import sys,os
os.chdir(Path(__file__).resolve().parents[1])
sys.path.insert(0,str(Path.cwd()/'tests'))
import acceptance as a
out=[]
for name,fn in [('PKI',a.certificates),('CRYPTO',a.crypto),('TRUST',a.trust),('STAFF',a.staff),('DENY',a.denied)]:
    a.trace.clear()
    start=datetime.now(timezone.utc).isoformat(timespec='seconds')
    result=fn()
    out.extend(['=== '+name+' ===',start,*a.trace,result,''])
    print(name,start,result)
dest=Path('evidence/sanitized_logs/M2_demo_repeat.txt')
dest.write_text('G03 M2 | Automated run | python3 tools/m2_record.py\nFunctions in tests/acceptance.py: certificates, crypto, trust, staff, denied.\n'+'\n'.join(out)+'\n')
