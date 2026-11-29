#!/usr/bin/env python3
"""VM-free test for guest/darwin_sitecustomize.py, the Python preload of the run-darwin phase: target code must see
macOS and must still be able to import urllib.request, which on 'darwin' needs the macOS-only C module _scproxy.
Python MCP servers in that phase used to die at import (ModuleNotFoundError: No module named '_scproxy').

python3 -I tests/test_darwin_preload.py
"""
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PRELOAD = os.path.join(ROOT, 'guest', 'darwin_sitecustomize.py')

# _scproxy is blocked first so the test means the same on a Linux runner and on a Mac (which has the real module)
CHECK = '''
import sys
sys.modules['_scproxy'] = None
exec(compile(open(sys.argv[1]).read(), sys.argv[1], 'exec'))
import os, platform, urllib.request
print(sys.platform, os.uname().sysname, platform.mac_ver()[0])
print(urllib.request.getproxies().get('https'))
print(urllib.request.proxy_bypass('example.org'))
'''


class DarwinPreload(unittest.TestCase):
    def test_urllib_imports_and_env_proxies_still_apply(self):
        env = dict(os.environ, https_proxy='http://127.0.0.1:3128', HTTPS_PROXY='http://127.0.0.1:3128')
        r = subprocess.run([sys.executable, '-I', '-c', CHECK, PRELOAD], capture_output=True, text=True, timeout=60,
                           env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.split('\n')[:3], ['darwin Darwin 15.5', 'http://127.0.0.1:3128', 'False'])


if __name__ == '__main__':
    unittest.main(verbosity=1)
