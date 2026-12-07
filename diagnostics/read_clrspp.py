import importlib.util
spec=importlib.util.spec_from_file_location("fatlib","/tmp/claude-0/fatlib.py")
fl=importlib.util.module_from_spec(spec); spec.loader.exec_module(fl)
root=fl.readdir(fl.rootclus)
e=fl.find(root,'CLRSPP.REG')
if e:
    print(fl.readfile(e).decode('latin1','replace'))
else:
    print("CLRSPP.REG not found at root")
