import argparse, subprocess, sys
from . import __version__
from .core import analyze, render
SEV={"low":0,"medium":1,"high":2,"critical":3}
def main(argv=None):
 p=argparse.ArgumentParser(prog="review-gate",description="Deterministic gate for AI-written diffs: risk, missing tests, auth, secrets, timeouts, complexity.")
 p.add_argument("--version",action="version",version=__version__)
 p.add_argument("--diff",help="Unified diff file (default: git diff HEAD)")
 p.add_argument("--base",help="Git base ref, e.g. origin/main")
 p.add_argument("--format",choices=["table","json","markdown","html"],default="table")
 p.add_argument("--output")
 p.add_argument("--fail-on",choices=list(SEV),default="high")
 p.add_argument("--min-score",type=int,default=0)
 a=p.parse_args(argv)
 try:
  if a.diff=="-": text=sys.stdin.read()
  elif a.diff: text=open(a.diff,encoding="utf-8",errors="replace").read()
  else:
   cmd=["git","diff",a.base+"...HEAD"] if a.base else ["git","diff","HEAD"]
   text=subprocess.run(cmd,capture_output=True,text=True,check=True).stdout
 except Exception as e:
  print(f"error: {e}",file=sys.stderr); return 2
 r=analyze(text); out=render(r,a.format)
 if a.output: open(a.output,"w",encoding="utf-8").write(out)
 else: print(out)
 if r["score"]<a.min_score: return 1
 return 1 if any(SEV[x["severity"]]>=SEV[a.fail_on] for x in r["findings"]) else 0
if __name__=="__main__": raise SystemExit(main())
