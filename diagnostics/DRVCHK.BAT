@echo off
echo ===DRIVES=== > COM1
vol C: >> COM1 2>&1
echo ---D--- >> COM1
vol D: >> COM1 2>&1
dir D:\ >> COM1 2>&1
echo ---E--- >> COM1
vol E: >> COM1 2>&1
dir E:\ >> COM1 2>&1
echo ---F--- >> COM1
vol F: >> COM1 2>&1
dir F:\ >> COM1 2>&1
echo ===DONE=== >> COM1
