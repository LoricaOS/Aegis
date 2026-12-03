#!/usr/bin/env python3
"""Timing normalization must retain environment/cache/overlap caveats."""
import copy
import importlib.util
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("timing", ROOT / "tools/apple-timing-report.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
timing = {"schema":"aegis.apple.timing1","build":"runtime-qr1","unit":"counter-ticks",
          "freq":"0xf4240","hz":"0x64","midr":"0x1234","sctlr":"0x985","ctr":"0x40004","run":"0x42",
          "panic":"","batch":["0x100","0x1000"],"ticks":"0xf","user_fiq":"0xc","idle_fiq":"0x3",
          "ops":{k:["0x2","0xa","0x4","0x6"] for k in
                 ("getpid","fork","exec","wait","sleep","io","other","exit_reap")}}
for key in ("boot","wall","init","spawn","hash","copy","mount","cache","fault","observer","qr",
            "counter_min","late_max"):
    timing[key]="0xa"
results={"build":"runtime-qr1","phase":"suite-complete","run":"0x42","sctlr":"0x985",
         "passed":"0xfff","failed":"0x0","not_run":"0x0","reason":"0x0"}
text=module.render(timing,"native","fixture",results)
assert "PASS" in text and "instruction cache is OFF" in text
assert "10.000" in text and "5.000" in text and "not CPU clock/cycles" in text
assert "overlap" in text and "x86/Pi 5" in text
assert "64/64 bytes" in text
different=copy.deepcopy(timing); different["ctr"]="0x50005"
assert "line minima differ" in module.render(different,"native","fixture",results)
assert "QEMU/TCG timings validate accounting only" in module.render(timing,"qemu","fixture",results)
partial=dict(results,failed="0x4",passed="0xffb")
assert "PARTIAL/FAILED" in module.render(timing,"native","fixture",partial)
assert "UNVERIFIED" in module.render(timing,"native","fixture")
cache_on=dict(timing,build="icache-qr1",sctlr="0x1985")
cache_on_results=dict(results,build="icache-qr1",sctlr="0x1985")
assert "instruction cache is OFF" not in module.render(cache_on,"native","fixture",cache_on_results)
shell=dict(cache_on,build="shell-qr1")
shell_results=dict(cache_on_results,build="shell-qr1",passed="0x3fff")
assert "— PASS" in module.render(shell,"native","fixture",shell_results)
assert "PARTIAL/FAILED" in module.render(shell,"native","fixture",dict(shell_results,passed="0xfff"))
interactive=dict(shell,build="interactive-qr1")
interactive_results=dict(shell_results,build="interactive-qr1",passed="0x7fff")
assert "— PASS" in module.render(interactive,"native","fixture",interactive_results)
assert "PARTIAL/FAILED" in module.render(
    interactive,"native","fixture",dict(interactive_results,passed="0x3fff"))
for bad_timing,bad_results in (
        (dict(cache_on,sctlr="0x985"),dict(cache_on_results,sctlr="0x985")),
        (dict(shell,sctlr="0x985"),dict(shell_results,sctlr="0x985")),
        (cache_on,results),
        (cache_on,dict(cache_on_results,sctlr="0x985"))):
    try: module.render(bad_timing,"native","fixture",bad_results)
    except ValueError: pass
    else: raise AssertionError("unqualified or mismatched cache/build state accepted")
for kind in ("frequency","float","samples","run"):
    bad=copy.deepcopy(timing)
    if kind=="frequency": bad["freq"]="0x0"
    elif kind=="float": bad["freq"]=1e6
    elif kind=="samples": bad["ops"]["getpid"]=["0x2","0x1","0x4","0x6"]
    else: bad["run"]="0x43"
    try: module.render(bad,"native","fixture",results)
    except ValueError: pass
    else: raise AssertionError(kind)
print("PASS: timing units/cache/TCG/partial-run caveats, exact normalization and malformed/mismatched refusal")
