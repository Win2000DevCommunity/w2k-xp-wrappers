import importlib.util
spec=importlib.util.spec_from_file_location("fatlib","/tmp/claude-0/fatlib.py")
fl=importlib.util.module_from_spec(spec); spec.loader.exec_module(fl)
root=fl.readdir(fl.rootclus)
for nm in ['SVCDEL.EXE','MKOSPP.EXE','EXSVCACC.EXE','SLOPENX.EXE','SLPOP.EXE','CLRSPP.REG']:
    e=fl.find(root,nm)
    print(f"  {nm:16s} {'present '+str(e[4])+'B '+e[5] if e else 'MISSING'}")
