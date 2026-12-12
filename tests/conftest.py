import os, sys, tempfile
_home = tempfile.mkdtemp(prefix="strazce-testhome-")
os.environ["HOME"] = _home
os.environ["XDG_CONFIG_HOME"] = os.path.join(_home, ".config")
os.environ["XDG_DATA_HOME"] = os.path.join(_home, ".local", "share")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
