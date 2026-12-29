import pytest
from vulnforge.validation.scorecard import BenchmarkCase, score_benchmark

def case(cid,tid,cl,expected):
    return BenchmarkCase(cid,tid,cl,expected,"gt://"+cid,"independent-reviewer")

def test_scorecard_separates_tp_fp_tn_fn_inconclusive_and_untested():
    cases=[case("hit","app-a","bola","VULNERABLE"),case("miss","app-a","redirect","VULNERABLE"),
           case("clean","app-b","bola","PATCHED"),case("candidate","app-b","sqli","PATCHED"),
           case("missing","app-b","ssrf","VULNERABLE")]
    scans={"hit":{"vulnerability_matrix":[{"class_id":"bola","status":"CONFIRMED","verified":1,"executed":1}]},
      "miss":{"vulnerability_matrix":[{"class_id":"redirect","status":"TESTED_CLEAN","verified":0,"executed":1}]},
      "clean":{"vulnerability_matrix":[{"class_id":"bola","status":"TESTED_CLEAN","verified":0,"executed":1}]},
      "candidate":{"vulnerability_matrix":[{"class_id":"sqli","status":"OBSERVATION_ONLY","verified":0,"executed":1,"reproduced_observations":1}]}}
    score=score_benchmark(benchmark_id="b1",target_environment="isolated-lab",ground_truth=cases,scans=scans,
      minimum_positive=1,minimum_negative=1,minimum_targets=2,minimum_classes=2)
    assert (score.tp,score.fp,score.tn,score.fn,score.untested,score.inconclusive)==(1,0,1,1,1,1)
    assert score.precision==1.0 and score.recall==0.5 and score.candidate_on_patched==1
    assert score.qualification=="INCOMPLETE"

def test_unexecuted_checks_are_not_true_negatives():
    c=[case("blocked","app-a","ssrf","PATCHED")]
    score=score_benchmark(benchmark_id="b",target_environment="staging",ground_truth=c,
      scans={"blocked":{"vulnerability_matrix":[{"class_id":"ssrf","status":"BLOCKED","executed":0,"verified":0}]}},
      minimum_positive=0,minimum_negative=0,minimum_targets=1,minimum_classes=1)
    assert score.untested==1 and score.tn==0 and score.qualification=="INCOMPLETE"

def test_insufficient_target_diversity_fails_qualification():
    cases=[case("p1","app-a","bola","VULNERABLE"),case("n1","app-a","bola","PATCHED"),
           case("p2","app-a","redirect","VULNERABLE"),case("n2","app-a","redirect","PATCHED")]
    scans={c.case_id:{"vulnerability_matrix":[{"class_id":c.class_id,
      "status":"CONFIRMED" if c.expected=="VULNERABLE" else "TESTED_CLEAN",
      "verified":int(c.expected=="VULNERABLE"),"executed":1}]} for c in cases}
    score=score_benchmark(benchmark_id="b",target_environment="staging",ground_truth=cases,scans=scans,
      minimum_positive=2,minimum_negative=2,minimum_targets=2,minimum_classes=2)
    assert score.qualification=="INSUFFICIENT_SAMPLE"

def test_case_manifest_validation_is_strict():
    with pytest.raises(ValueError,match="VULNERABLE or PATCHED"):
        BenchmarkCase.from_dict({"case_id":"x","target_id":"a","class_id":"bola","expected":"MAYBE",
          "ground_truth_ref":"gt://x","evaluator":"e"})

def test_tested_clean_label_without_execution_is_not_a_true_negative():
    c=[case("no-run","app-a","bola","PATCHED")]
    score=score_benchmark(benchmark_id="b",target_environment="staging",ground_truth=c,
      scans={"no-run":{"vulnerability_matrix":[{"class_id":"bola","status":"TESTED_CLEAN","executed":0,"verified":0}]}},
      minimum_positive=0,minimum_negative=0,minimum_targets=1,minimum_classes=1)
    assert score.untested==1 and score.tn==0

def test_patched_control_candidate_signals_require_manual_review():
    cases=[case("v1","app-a","bola","VULNERABLE"),case("p1","app-b","bola","PATCHED")]
    scans={"v1":{"vulnerability_matrix":[{"class_id":"bola","status":"CONFIRMED","verified":1,"executed":1}]},
      "p1":{"vulnerability_matrix":[{"class_id":"bola","status":"TESTED_CLEAN","verified":0,"executed":1,"reproduced_observations":1}]}}
    score=score_benchmark(benchmark_id="b",target_environment="staging",ground_truth=cases,scans=scans,
      minimum_positive=1,minimum_negative=1,minimum_targets=2,minimum_classes=1)
    assert score.candidate_on_patched==1
    assert score.qualification=="REVIEW_CANDIDATE_SIGNALS"
