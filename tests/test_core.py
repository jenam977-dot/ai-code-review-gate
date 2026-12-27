import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parents[1]/"src"))
from ai_code_review_gate.core import analyze, render
from ai_code_review_gate.cli import main
BAD=pathlib.Path(__file__).parents[1]/"examples/bad.diff"
GOOD=pathlib.Path(__file__).parents[1]/"examples/good.diff"
def codes(r): return {x["code"] for x in r["findings"]}
def test_bad_blocked_and_redacted():
 r=analyze(BAD.read_text()); assert r["verdict"]=="BLOCK"
 assert {"RG001","RG020","RG021","RG102"} <= codes(r)
 for fmt in ("table","json","markdown","html"): assert "supersecretvalue123" not in render(r,fmt)
def test_good_passes():
 r=analyze(GOOD.read_text()); assert r["verdict"]=="PASS" and r["score"]==100
def test_cli_exit_codes(tmp_path):
 assert main(["--diff",str(BAD)])==1
 assert main(["--diff",str(GOOD)])==0
 assert main(["--diff",str(tmp_path/"missing.diff")])==2
def test_large_diff():
 text="diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1,1 +1,500 @@\n"+"+x=1\n"*450
 assert "RG100" in codes(analyze(text))
def test_assertion_removed():
 text="""diff --git a/tests/test_a.py b/tests/test_a.py
--- a/tests/test_a.py
+++ b/tests/test_a.py
@@ -1,3 +1,2 @@
-    assert x == 1
-    assert y == 2
+    assert x == 1
"""
 assert "RG103" in codes(analyze(text))
