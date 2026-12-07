import importlib.util
spec=importlib.util.spec_from_file_location("fatlib","/tmp/claude-0/fatlib.py")
fl=importlib.util.module_from_spec(spec); spec.loader.exec_module(fl)
root=fl.readdir(fl.rootclus)
for e in root:
    if e[1].endswith('.BAT') or e[1].endswith('.VBS'):
        try: data=fl.readfile(e).decode('latin1','replace')
        except: continue
        if any(k in data.lower() for k in ['ospp.vbs','inpkey','slmgr','installproduct','/act','cscript']):
            print("### %s ###"%e[1]); 
            for ln in data.splitlines():
                if any(k in ln.lower() for k in ['ospp','inpkey','slmgr','cscript','installproduct','/act']):
                    print("   "+ln.strip())
