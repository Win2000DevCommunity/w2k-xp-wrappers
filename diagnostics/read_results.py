import importlib.util
spec=importlib.util.spec_from_file_location("fatlib","/tmp/claude-0/fatlib.py")
fl=importlib.util.module_from_spec(spec); spec.loader.exec_module(fl)
root=fl.readdir(fl.rootclus)
for nm in ['OTR28.TXT','SLOPENX.TXT','OTR27.TXT','OTR26.TXT']:
    e=fl.find(root,nm)
    if not e: 
        print(f"--- {nm}: not found ---"); continue
    data=fl.readfile(e).decode('latin1','replace')
    print(f"=========== {nm} ({e[4]} bytes, {e[5]}) ===========")
    print(data.strip())
    print()
