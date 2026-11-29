"""Python preload for the run-darwin phase, inside the audit VM (installed as /opt/audit/darwin/sitecustomize.py,
found through PYTHONPATH). Makes interpreted target code believe it runs on macOS, so Mac-only code paths run and get
recorded. Native code still sees Linux. Never fails the target."""
try:
    import os, sys, posix, pwd

    _u = os.uname()
    _mac = posix.uname_result(('Darwin', _u.nodename, '24.5.0',
                               'Darwin Kernel Version 24.5.0: Tue Apr 22 19:54:43 PDT 2025; '
                               'root:xnu-11417.121.6~2/RELEASE_ARM64_T6041', 'arm64'))
    os.uname = lambda: _mac
    sys.platform = 'darwin'

    # On 'darwin' urllib.request imports _scproxy (macOS system proxy settings), a C module only real macOS has; without
    # it every target that imports urllib.request (directly or through a library) dies at import. Stand in for it with
    # "no system proxies": proxy environment variables still apply as usual.
    try:
        import _scproxy  # noqa: F401
    except ImportError:
        import types
        _sc = types.ModuleType('_scproxy')
        _sc._get_proxy_settings = lambda: {'exclude_simple': False, 'exceptions': ()}
        _sc._get_proxies = lambda: {}
        sys.modules['_scproxy'] = _sc

    def _fix(p):
        home = '/Users/' + p.pw_name if p.pw_dir.startswith('/home/') else p.pw_dir
        return pwd.struct_passwd((p.pw_name, p.pw_passwd, p.pw_uid, p.pw_gid, p.pw_gecos, home, '/bin/zsh'))

    _getpwuid, _getpwnam = pwd.getpwuid, pwd.getpwnam
    pwd.getpwuid = lambda uid: _fix(_getpwuid(uid))
    pwd.getpwnam = lambda name: _fix(_getpwnam(name))

    import platform
    platform._uname_cache = None
    platform.mac_ver = lambda release='', versioninfo=('', '', ''), machine='': ('15.5', ('', '', ''), 'arm64')
except Exception:
    pass
