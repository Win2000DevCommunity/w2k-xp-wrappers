import importlib.util
spec=importlib.util.spec_from_file_location("fatlib","/tmp/claude-0/fatlib.py")
fl=importlib.util.module_from_spec(spec); spec.loader.exec_module(fl)
root=fl.readdir(fl.rootclus)
for nm in ['CONFIG.XML','OICFG.XML','OICONFIG.XML','OINST.BAT','OINST2.BAT','OINST3.BAT','OINST4.BAT','SPTEST.BAT']:
    e=fl.find(root,nm)
    if not e: print(f"--- {nm}: NOT FOUND ---"); continue
    data=fl.readfile(e).decode('latin1','replace')
    print(f"--- {nm} ({e[4]} bytes) ---"); print(data); print()
