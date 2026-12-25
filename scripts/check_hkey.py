import re
html = open('static/index.html', encoding='utf-8').read()
html = re.sub(r'const HKEY = "[^"]+"', 'const HKEY = "phishguard_scan_history"', html)
open('static/index.html', 'w', encoding='utf-8').write(html)
print('replaced')
