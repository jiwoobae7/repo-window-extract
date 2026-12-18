"""Frozen file-level V2 extraction, one version both groups.

Config: config.json file_level_extraction (v2_filelevel_frozen_2026-12-18,
re-frozen pre-outcomes after the 18 Dec pilot).
Non-merge commits reachable from HEAD (live: current default-branch HEAD;
gone/SWH: recorded head revision); author-date month; added files from
git -c diff.renameLimit=1000 log --raw -M50% (explicit rename detection,
status A); gross insertions from git diff-tree --root -r --numstat
--no-renames.
V2 explore iff added>=1 and gross insertions>30. Bulk iff added>=50 or
insertions>=5000. Joined projects are re-extracted with this identical
code/config hash; no vintage mixing."""
import subprocess, hashlib, json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).parent))
from common import CONFIG

def extraction_hash():
    return hashlib.sha256(json.dumps(CONFIG['file_level_extraction'],sort_keys=True).encode()).hexdigest()[:16]

def extract_repo(path):
    fmt='COMMIT%x09%H%x09%ad%x09%ae%x09%s'
    p=subprocess.run(['git','-c','diff.renameLimit=1000','-c','core.fsmonitor=',
                      '-c','core.pager=cat','-c','diff.external=',
                      '-c','core.hooksPath=/dev/null','-c','gc.auto=0',
                      '-C',str(path),'log','--no-merges',f'--format={fmt}',
                      '--date=format:%Y-%m-%d','--raw','-M50%'],
                     capture_output=True,text=True,errors='replace',timeout=1800)
    if p.returncode!=0: raise RuntimeError(p.stderr[-300:])
    rec={}; cur=None
    for line in p.stdout.splitlines():
        if line.startswith('COMMIT\t'):
            parts=line.split('\t',4)
            if len(parts)>=4:
                cur=parts[1]
                if cur not in rec:
                    rec[cur]={'sha':cur,'author_date':parts[2],'author_email':parts[3].strip().lower(),
                              'subject':parts[4] if len(parts)>4 else '','n_added':0,'insertions':0}
                else: cur=None
            else: cur=None
        elif cur and line.startswith(':'):
            status=line.split('\t')[0].strip().split()[-1]
            if status.startswith('A'): rec[cur]['n_added']+=1
    added=[h for h,v in rec.items() if v['n_added']>=1]
    if added:
        q=subprocess.run(['git','-c','core.fsmonitor=','-c','core.pager=cat',
                          '-c','diff.external=','-c','core.hooksPath=/dev/null',
                          '-c','gc.auto=0','-C',str(path),'diff-tree','--root',
                          '-r','--numstat','--no-renames','--stdin'],
                         input='\n'.join(added)+'\n',capture_output=True,text=True,errors='replace',timeout=1800)
        if q.returncode!=0: raise RuntimeError(q.stderr[-300:])
        cur=None; tot=0
        def flush():
            if cur in rec: rec[cur]['insertions']=tot
        for line in q.stdout.splitlines():
            if len(line)==40 and all(c in '0123456789abcdef' for c in line):
                flush(); cur=line; tot=0
            elif cur and '\t' in line:
                a=line.split('\t')[0]
                if a not in ('-',''):
                    try: tot+=int(a)
                    except ValueError: pass
        flush()
    import re
    squash=re.compile(CONFIG['squash_regex'])
    for v in rec.values():
        v['month']=v['author_date'][:7]
        v['v2_explore']=int(v['n_added']>=1 and v['insertions']>30)
        v['bulk_flag']=int(v['n_added']>=CONFIG['bulk_flag']['added_files_gte'] or v['insertions']>=CONFIG['bulk_flag']['gross_insertions_gte'])
        v['squash_flag']=int(bool(squash.search(v['subject'] or '')))
        v['extraction_version']=CONFIG['file_level_extraction']['version']
        v['extraction_hash']=extraction_hash()
    return sorted(rec.values(),key=lambda r:(r['author_date'],r['sha']))
