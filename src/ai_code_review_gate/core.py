import re, html, json
from dataclasses import dataclass, asdict

SEV={"critical":25,"high":15,"medium":8,"low":3}
@dataclass
class Finding:
 code:str; severity:str; title:str; file:str; line:int; evidence:str; fix:str
@dataclass
class FileDiff:
 path:str; added:list; removed:list
 # added: (lineno,text)

def parse_diff(text):
 files=[]; cur=None; new_line=0
 for raw in text.splitlines():
  if raw.startswith("diff --git "):
   m=re.search(r" b/(.+)$",raw); path=m.group(1) if m else "unknown"
   cur=FileDiff(path,[],[]); files.append(cur)
  elif raw.startswith("+++ b/") and cur is not None:
   cur.path=raw[6:]
  elif raw.startswith("@@"):
   m=re.search(r"\+(\d+)",raw); new_line=int(m.group(1)) if m else 1
  elif cur is not None and raw.startswith("+") and not raw.startswith("+++"):
   cur.added.append((new_line,raw[1:])); new_line+=1
  elif cur is not None and raw.startswith("-") and not raw.startswith("---"):
   cur.removed.append(raw[1:])
  elif cur is not None and raw.startswith(" "):
   new_line+=1
 return files

def is_test(p): return bool(re.search(r"(^|/)(tests?|__tests__|spec)(/|_)|(_test|test_|\.test\.|\.spec\.)",p,re.I))
def is_source(p): return bool(re.search(r"\.(py|js|jsx|ts|tsx|go|rb|java|php|rs|cs)$",p)) and not is_test(p)
def redact(s):
 s=re.sub(r"(?i)(api[_-]?key|secret|password|token)(\s*[:=]\s*)['\"][^'\"]+['\"]",r"\1\2'[REDACTED]'",s)
 s=re.sub(r"\b(sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b","[REDACTED]",s)
 return s.strip()[:160]

RULES=[
 ("RG001","critical","Hardcoded secret",r"(?i)(api[_-]?key|secret|password|passwd|token)\s*[:=]\s*['\"][^'\"]{8,}['\"]|sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}","Move to environment/secret manager and rotate if real."),
 ("RG002","critical","Shell execution",r"\b(os\.system|shell\s*=\s*True|execSync|child_process\.exec)\b","Use argument arrays, allowlists, never shell strings with input."),
 ("RG003","high","Dynamic code execution",r"\b(eval|exec)\s*\(","Remove eval/exec; parse data with a safe parser."),
 ("RG004","high","Possible SQL string building",r"(?i)(select|insert|update|delete).{0,80}(\+|%s|f['\"]|\$\{)","Use parameterized queries."),
 ("RG005","high","Unsafe HTML injection",r"dangerouslySetInnerHTML|innerHTML\s*=|v-html","Sanitize or use text rendering."),
 ("RG006","high","Wildcard CORS",r"(?i)allow_origins\s*=\s*\[['\"]\*|Access-Control-Allow-Origin['\"]?\s*[:=]\s*['\"]\*|cors\(\s*\)","Restrict origins, especially with credentials."),
 ("RG007","medium","Debug mode enabled",r"(?i)\bdebug\s*[:=]\s*(true|1)\b","Disable debug in production."),
 ("RG008","medium","Swallowed exception",r"except[^:]*:\s*(pass|continue)|catch\s*\([^)]*\)\s*\{\s*\}","Log with context and handle/re-raise."),
 ("RG009","medium","Bare except",r"^\s*except\s*:","Catch specific exceptions."),
 ("RG010","low","TODO/FIXME added",r"\b(TODO|FIXME|XXX|HACK)\b","Resolve or link an issue with owner."),
 ("RG011","high","TLS verification disabled",r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true","Keep certificate verification on."),
 ("RG012","high","Weak JWT fallback secret",r"(?i)jwt.{0,60}(\|\||or)\s*['\"][^'\"]+['\"]","Fail startup if JWT secret missing."),
 ("RG013","medium","Money as float",r"(?i)\b(price|amount|balance|total)\b.{0,30}\bfloat\b|parseFloat\([^)]*(price|amount)","Use integer minor units or Decimal."),
 ("RG014","medium","Sensitive data logging",r"(?i)(print|console\.log|logger\.\w+)\([^)]*(password|token|secret|authorization)","Never log secrets or auth headers."),
]

def analyze(text):
 files=parse_diff(text); findings=[]
 def add(code,sev,title,file,line,ev,fix): findings.append(Finding(code,sev,title,file,line,redact(ev),fix))
 total_added=sum(len(f.added) for f in files); total_removed=sum(len(f.removed) for f in files)
 changed=total_added+total_removed
 if changed>1000: add("RG100","high","Diff too large to review safely","(diff)",0,f"{changed} changed lines across {len(files)} files","Split into <400-line logical changes.")
 elif changed>400: add("RG100","medium","Large diff — review quality drops","(diff)",0,f"{changed} changed lines across {len(files)} files","Consider splitting; review in sittings.")
 if len(files)>20: add("RG101","medium","Many files touched","(diff)",0,f"{len(files)} files","Check scope creep; separate refactor from behavior.")
 src=[f for f in files if is_source(f.path) and f.added]
 tests=[f for f in files if is_test(f.path)]
 if src and not tests:
  add("RG102","high","Source changed with no tests","(diff)",0,f"{len(src)} source file(s), 0 test files","Add/update tests for new behavior and edge cases.")
 # test weakening
 for f in tests:
  removed_assert=sum(1 for l in f.removed if "assert" in l or "expect(" in l)
  added_assert=sum(1 for _,l in f.added if "assert" in l or "expect(" in l)
  if removed_assert>added_assert: add("RG103","high","Assertions removed",f.path,0,f"{removed_assert} removed vs {added_assert} added","Explain why assertions were weakened.")
  for ln,l in f.added:
   if re.search(r"\b(skip|xit|xdescribe|pytest\.mark\.skip|@unittest\.skip)\b",l): add("RG104","medium","Test skipped",f.path,ln,l,"Unskip or link issue.")
 all_added="\n".join(l for f in files for _,l in f.added)
 for f in files:
  branch=0
  for ln,l in f.added:
   if re.search(r"\b(if|elif|for|while|case|catch|except)\b|&&|\|\|",l): branch+=1
   for code,sev,title,pat,fix in RULES:
    if re.search(pat,l): add(code,sev,title,f.path,ln,l,fix)
   # timeout calls
   if re.search(r"\b(requests\.(get|post|put|delete|request)|httpx\.(get|post)|urllib\.request\.urlopen)\s*\(",l) and "timeout" not in l:
    add("RG020","high","HTTP call without timeout",f.path,ln,l,"Set explicit timeout and handle timeout errors.")
   if re.search(r"\bfetch\s*\(",l) and not re.search(r"signal|AbortController|timeout",all_added):
    add("RG020","medium","fetch without abort/timeout",f.path,ln,l,"Use AbortController with a deadline.")
   # route without auth nearby in file added text
   if re.search(r"@(app|router)\.(get|post|put|delete|patch)\b|router\.(get|post|put|delete)\s*\(",l):
    window="\n".join(x for _,x in f.added if not x.strip().startswith(("#","//")))
    if not re.search(r"(?i)auth|login_required|permission|Depends\(|middleware|guard|session|current_user",window):
     add("RG021","high","New route with no visible auth guard",f.path,ln,l,"Verify authentication AND object-level authorization.")
   if re.search(r"(?i)webhook",l) and not re.search(r"(?i)signature|verify|hmac|idempot",all_added):
    add("RG022","high","Webhook without signature/idempotency evidence",f.path,ln,l,"Verify signature; make processing idempotent.")
   if re.search(r"(?i)while\s+True|for\s*\(;;\)",l) and re.search(r"(?i)retry|request|fetch",all_added) and not re.search(r"(?i)backoff|max.*attempt|deadline",all_added):
    add("RG023","medium","Retry/loop without bound evidence",f.path,ln,l,"Cap attempts, add backoff+jitter and deadline.")
  if branch>=15: add("RG024","medium","High branch complexity added",f.path,0,f"{branch} branch points added","Extract functions; add branch tests.")
  if re.search(r"(?i)migration|migrate",f.path) and f.added and not re.search(r"(?i)downgrade|rollback|down\(|reverse", "\n".join(x for _,x in f.added)):
   add("RG025","medium","Migration without rollback evidence",f.path,0,f.path,"Add downgrade/rollback or document irreversibility.")
  if re.search(r"(package\.json|requirements.*\.txt|pyproject\.toml|go\.mod|Cargo\.toml|Gemfile)$",f.path) and f.added:
   add("RG026","low","Dependency manifest changed",f.path,0,f"{len(f.added)} added lines","Verify package exists, is intended, pinned, lockfile updated.")
 # dedupe
 seen=set(); uniq=[]
 for x in findings:
  k=(x.code,x.file,x.line,x.evidence)
  if k not in seen: seen.add(k); uniq.append(x)
 findings=sorted(uniq,key=lambda x:-SEV[x.severity])
 penalty=0
 for i,x in enumerate(findings): penalty+=SEV[x.severity]*(0.85**i)
 score=max(0,round(100-penalty))
 verdict="BLOCK" if any(x.severity=="critical" for x in findings) or score<50 else ("REVIEW" if findings else "PASS")
 checklist=[]
 areas=[("RG001","Secrets rotated/moved?"),("RG021","Every new route: auth + object ownership checked?"),("RG020","External calls: timeout, retry bound, failure state?"),("RG102","Tests cover happy + edge + failure paths?"),("RG100","Diff split into reviewable logical pieces?"),("RG025","Migration rollback tested?"),("RG022","Webhook signature + duplicate delivery tested?"),("RG026","New packages real, pinned, lockfile committed?")]
 codes={x.code for x in findings}
 for c,q in areas:
  if c in codes: checklist.append(q)
 checklist += ["Scope matches task — no unrelated refactor?","Error/empty/timeout cases handled, not only happy path?","No sensitive data in logs?"]
 return {"score":score,"grade":"A" if score>=90 else "B" if score>=75 else "C" if score>=60 else "D" if score>=40 else "F","verdict":verdict,"files":len(files),"added":total_added,"removed":total_removed,"findings":[asdict(x) for x in findings],"checklist":checklist}

def render(r,fmt):
 if fmt=="json": return json.dumps(r,indent=2)
 if fmt=="markdown":
  lines=[f"# AI Code Review Gate — {r['verdict']} ({r['score']}/100 {r['grade']})","",f"Files {r['files']} · +{r['added']} -{r['removed']}",""]
  for x in r["findings"]: lines.append(f"- **{x['severity'].upper()} {x['code']} {x['title']}** `{x['file']}:{x['line']}` — {x['evidence']}  \n  Fix: {x['fix']}")
  lines+=["","## Reviewer checklist"]+[f"- [ ] {c}" for c in r["checklist"]]
  return "\n".join(lines)
 if fmt=="html":
  rows="".join(f"<tr><td>{html.escape(x['severity'])}</td><td>{x['code']}</td><td>{html.escape(x['title'])}</td><td>{html.escape(x['file'])}:{x['line']}</td><td>{html.escape(x['evidence'])}</td><td>{html.escape(x['fix'])}</td></tr>" for x in r["findings"])
  checks="".join(f"<li><label><input type=checkbox> {html.escape(c)}</label></li>" for c in r["checklist"])
  return f"<!DOCTYPE html><html><head><meta charset=utf-8><title>AI Code Review Gate</title><style>body{{font-family:system-ui;margin:2rem}}table{{border-collapse:collapse}}td,th{{border:1px solid #ccc;padding:.4rem}}</style></head><body><h1>{r['verdict']} — {r['score']}/100 ({r['grade']})</h1><p>Files {r['files']} · +{r['added']} -{r['removed']}</p><table><tr><th>Severity</th><th>Code</th><th>Finding</th><th>Location</th><th>Evidence</th><th>Fix</th></tr>{rows}</table><h2>Reviewer checklist</h2><ul>{checks}</ul></body></html>"
 lines=[f"AI Code Review Gate: {r['verdict']}  score {r['score']}/100 ({r['grade']})  files {r['files']} +{r['added']} -{r['removed']}"]
 for x in r["findings"]: lines.append(f"[{x['severity'].upper()}] {x['code']} {x['title']} {x['file']}:{x['line']} — {x['evidence']} | Fix: {x['fix']}")
 lines.append("Checklist:"); lines+=[f" [ ] {c}" for c in r["checklist"]]
 return "\n".join(lines)
