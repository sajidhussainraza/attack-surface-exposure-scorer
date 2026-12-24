import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'src'))
import importlib.util
_spec=importlib.util.spec_from_file_location('core', Path(__file__).resolve().parents[1]/'src'/'attack_surface_exposure_scorer'/'core.py')
core=importlib.util.module_from_spec(_spec); _spec.loader.exec_module(core)
sys.modules['core']=core
from core import analyze
import unittest
class T(unittest.TestCase):
    def test_https_clean(self):
        r=analyze([{"host":"h","port":443,"internet_facing":True}]); self.assertEqual(r["exposure_score"],0); self.assertEqual(r["level"],"low")
    def test_telnet_double(self):
        r=analyze([{"host":"h","port":23,"internet_facing":True}]); self.assertEqual(r["exposure_score"],35); self.assertEqual(len(r["findings"]),2)
    def test_database_critical(self):
        r=analyze([{"host":"h","port":3306,"internet_facing":True}]); self.assertEqual(r["findings"][0]["severity"],"critical")
    def test_internal_ignored(self):
        r=analyze([{"host":"h","port":3389,"internet_facing":False}]); self.assertEqual(r["exposure_score"],0)
    def test_eol(self):
        r=analyze([{"host":"h","port":443,"internet_facing":True,"eol":True}]); self.assertEqual(r["exposure_score"],15)
    def test_cap(self):
        r=analyze([{"host":str(i),"port":3306,"internet_facing":True} for i in range(10)]); self.assertEqual(r["exposure_score"],100)
    def test_level_high(self):
        r=analyze([{"host":"h","port":22,"internet_facing":True},{"host":"h2","port":21,"internet_facing":True}]); self.assertEqual(r["level"],"high")
    def test_empty(self): self.assertEqual(analyze([])["level"],"low")

if __name__=='__main__': unittest.main()
