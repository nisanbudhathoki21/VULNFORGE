"""Blinded benchmark scoring against evaluator-maintained ground truth.

Only independently VERIFIED findings count as detections. A class is a true
negative only when the corresponding check actually ran and the report marks
it TESTED_CLEAN. Missing, blocked, unsupported, observation-only and
inconclusive outcomes are never silently counted as clean.
"""
from __future__ import annotations
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional

EXPECTED={"VULNERABLE","PATCHED"}

@dataclass(frozen=True)
class BenchmarkCase:
    case_id:str
    target_id:str
    class_id:str
    expected:str
    ground_truth_ref:str
    evaluator:str
    @classmethod
    def from_dict(cls,item:Mapping[str,Any]):
        value=cls(*(str(item.get(k,"")) for k in ("case_id","target_id","class_id","expected","ground_truth_ref","evaluator")))
        if not all((value.case_id,value.target_id,value.class_id,value.ground_truth_ref,value.evaluator)):
            raise ValueError("Each case requires case_id, target_id, class_id, ground_truth_ref and evaluator.")
        if value.expected.upper() not in EXPECTED:
            raise ValueError("expected must be VULNERABLE or PATCHED.")
        return cls(value.case_id,value.target_id,value.class_id,value.expected.upper(),value.ground_truth_ref,value.evaluator)

@dataclass
class CaseResult:
    case_id:str
    target_id:str
    class_id:str
    expected:str
    observed:str
    matrix_status:str
    verified_findings:int
    candidate_signals:int

@dataclass
class Scorecard:
    generated_at:str
    benchmark_id:str
    target_environment:str
    target_count:int
    class_count:int
    cases:list[CaseResult]
    tp:int
    fp:int
    tn:int
    fn:int
    untested:int
    inconclusive:int
    tested_cases:int
    conclusive_cases:int
    candidate_on_patched:int
    precision:Optional[float]
    recall:Optional[float]
    false_positive_rate:Optional[float]
    coverage:float
    qualification:str
    limitations:list[str]
    def to_dict(self): return asdict(self)

def score_benchmark(*,benchmark_id:str,target_environment:str,ground_truth:Iterable[BenchmarkCase],
                    scans:Mapping[str,Mapping[str,Any]],minimum_positive:int=10,minimum_negative:int=10,
                    minimum_targets:int=2,minimum_classes:int=2)->Scorecard:
    if target_environment not in {"isolated-lab","staging","production-safe"}:
        raise ValueError("target_environment must be isolated-lab, staging, or production-safe.")
    cases=list(ground_truth)
    if not benchmark_id or not cases: raise ValueError("benchmark_id and at least one case are required.")
    if len({c.case_id for c in cases})!=len(cases): raise ValueError("case_id values must be unique.")
    if min(minimum_positive,minimum_negative,minimum_targets,minimum_classes)<0:
        raise ValueError("minimum sample thresholds cannot be negative.")
    targets=len({c.target_id for c in cases}); classes=len({c.class_id for c in cases})
    tp=fp=tn=fn=untested=inconclusive=candidate_on_patched=positive=negative=0
    rows=[]
    for case in cases:
        positive += case.expected=="VULNERABLE"
        negative += case.expected=="PATCHED"
        scan=scans.get(case.case_id)
        if scan is None:
            rows.append(CaseResult(case.case_id,case.target_id,case.class_id,case.expected,"UNTESTED","MISSING_REPORT",0,0))
            untested+=1; continue
        matrix=next((x for x in (scan.get("vulnerability_matrix") or []) if str(x.get("class_id",""))==case.class_id),{})
        status=str(matrix.get("status","NOT_REPORTED")).upper()
        verified=int(matrix.get("verified",0) or 0)
        if not verified:
            verified=sum(1 for f in (scan.get("findings") or []) if str(f.get("status","")).upper()=="VERIFIED" and str(f.get("class_id",""))==case.class_id)
        executed=int(matrix.get("executed",0) or 0)
        candidates=int(matrix.get("reproduced_observations",0) or 0)+int(matrix.get("inconclusive",0) or 0)
        tested=executed>0 or verified>0
        observed="VERIFIED" if verified else ("TESTED_NO_VERIFIED_FINDING" if tested else "UNTESTED")
        rows.append(CaseResult(case.case_id,case.target_id,case.class_id,case.expected,observed,status,verified,candidates))
        if not tested:
            untested+=1; continue
        if verified:
            if case.expected=="VULNERABLE": tp+=1
            else: fp+=1
        elif status=="TESTED_CLEAN":
            if case.expected=="VULNERABLE": fn+=1
            else:
                tn+=1
                if candidates: candidate_on_patched+=1
        else:
            inconclusive+=1
            if case.expected=="PATCHED" and candidates: candidate_on_patched+=1
    precision=tp/(tp+fp) if tp+fp else None
    recall=tp/(tp+fn) if tp+fn else None
    fpr=fp/(fp+tn) if fp+tn else None
    conclusive=tp+fp+tn+fn
    tested_cases=len(rows)-untested
    coverage=tested_cases/len(rows) if rows else 0.0
    limitations=[
      "Scores apply only to the supplied target versions, scope, identities, profiles and evaluator-defined cases.",
      "A patched control does not prove absence of vulnerabilities outside the tested properties.",
      "Candidate signals are tracked separately and are not verified findings.",
    ]
    if untested: limitations.append(f"{untested} case(s) were untested or lacked reports and were excluded from precision/recall.")
    if inconclusive: limitations.append(f"{inconclusive} case(s) were inconclusive and were not counted as clean.")
    if candidate_on_patched: limitations.append(f"{candidate_on_patched} patched control(s) produced candidate/observation signals; adjudicate these.")
    if target_environment=="isolated-lab": limitations.append("Isolated-lab qualification is not staging or production qualification.")
    insufficient=[]
    if positive<minimum_positive: insufficient.append(f"{positive}/{minimum_positive} vulnerable cases")
    if negative<minimum_negative: insufficient.append(f"{negative}/{minimum_negative} patched controls")
    if targets<minimum_targets: insufficient.append(f"{targets}/{minimum_targets} distinct target applications")
    if classes<minimum_classes: insufficient.append(f"{classes}/{minimum_classes} vulnerability classes")
    if insufficient:
        qualification="INSUFFICIENT_SAMPLE"
        limitations.append("Insufficient sample: "+", ".join(insufficient)+".")
    elif untested or inconclusive: qualification="INCOMPLETE"
    elif fp: qualification="FAIL_FALSE_POSITIVE_GATE"
    elif fn: qualification="FAIL_MISSED_FINDING_GATE"
    elif candidate_on_patched: qualification="REVIEW_CANDIDATE_SIGNALS"
    else: qualification="PASS_FOR_TESTED_CASES_ONLY"
    return Scorecard(datetime.now(timezone.utc).isoformat(),benchmark_id,target_environment,targets,classes,rows,
                     tp,fp,tn,fn,untested,inconclusive,tested_cases,conclusive,candidate_on_patched,
                     precision,recall,fpr,coverage,qualification,limitations)

def load_ground_truth(path:str|Path):
    doc=json.loads(Path(path).read_text(encoding="utf-8"))
    if doc.get("schema")!="vulnforge-independent-ground-truth/v1": raise ValueError("Unsupported ground-truth schema.")
    cases=[BenchmarkCase.from_dict(x) for x in doc.get("cases",[])]
    if not doc.get("benchmark_id") or not cases: raise ValueError("Ground truth requires benchmark_id and cases.")
    if len({x.case_id for x in cases})!=len(cases): raise ValueError("case_id values must be unique.")
    return str(doc["benchmark_id"]),str(doc.get("target_environment","")),cases

def load_scan_reports(paths:Iterable[str|Path]):
    reports={}
    for path in paths:
        doc=json.loads(Path(path).read_text(encoding="utf-8"))
        case_id=str(doc.get("benchmark_case_id",""))
        if not case_id: raise ValueError(f"Report {path} is missing benchmark_case_id.")
        if case_id in reports: raise ValueError(f"Duplicate report for case_id {case_id}.")
        reports[case_id]=doc
    return reports

def main(argv=None):
    import argparse
    parser=argparse.ArgumentParser(description="Score VulnForge reports against evaluator-maintained ground truth.")
    parser.add_argument("--ground-truth",required=True); parser.add_argument("--reports",nargs="+",required=True); parser.add_argument("--output",required=True)
    parser.add_argument("--minimum-positive",type=int,default=10); parser.add_argument("--minimum-negative",type=int,default=10)
    parser.add_argument("--minimum-targets",type=int,default=2); parser.add_argument("--minimum-classes",type=int,default=2)
    args=parser.parse_args(argv)
    benchmark,environment,cases=load_ground_truth(args.ground_truth)
    result=score_benchmark(benchmark_id=benchmark,target_environment=environment,ground_truth=cases,
      scans=load_scan_reports(args.reports),minimum_positive=args.minimum_positive,minimum_negative=args.minimum_negative,
      minimum_targets=args.minimum_targets,minimum_classes=args.minimum_classes)
    out=Path(args.output); out.parent.mkdir(parents=True,exist_ok=True); out.write_text(json.dumps(result.to_dict(),indent=2),encoding="utf-8")
    print(json.dumps({"qualification":result.qualification,"tp":result.tp,"fp":result.fp,"tn":result.tn,"fn":result.fn,
      "untested":result.untested,"inconclusive":result.inconclusive,"coverage":result.coverage},indent=2))
    return 0 if result.qualification=="PASS_FOR_TESTED_CASES_ONLY" else 2

if __name__=="__main__": raise SystemExit(main())
