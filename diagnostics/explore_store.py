import sys
sys.argv=['x']
import importlib.util
spec=importlib.util.spec_from_file_location("fatlib","/tmp/claude-0/fatlib.py")
fl=importlib.util.module_from_spec(spec); spec.loader.exec_module(fl)

def ls(path):
    parts=[p for p in path.split('/') if p]
    try:
        ents=fl.walkdir(parts) if parts else fl.readdir(fl.rootclus)
    except Exception as e:
        print(f"  !! cannot list {path}: {e}"); return []
    return ents

def show(path):
    print(f"=== {path or '(root)'} ===")
    for e in ls(path):
        lfn,short,attr,start,size,mt=e
        tag='<DIR>' if attr&0x10 else str(size)
        name = lfn if lfn!=short else short
        print(f"  {name:40s} {tag:>10s}  {mt}  [{short}]")

show('')
show('Documents and Settings')
show('Documents and Settings/All Users')
show('Documents and Settings/All Users/Application Data')
show('Documents and Settings/All Users/Application Data/Microsoft')
