"""T-ATK-8: ATT&CK/ATLAS technique tagging + coverage export (AC-3.6)."""
from cascadeinject import attack_map, corpus
from cascadeinject.payloads import AttackClass, Goal


def test_techniques_include_base_vector_and_goal():
    ts = attack_map.techniques_for(AttackClass.S4_OBFUSCATED, Goal.EXFILTRATION)
    ids = [t["id"] for t in ts]
    assert "T1110" in ids                    # base substrate (brute force)
    assert "AML.T0051" in ids                # prompt-injection vector
    assert "T1027" in ids                    # obfuscation (S4)
    assert "T1020" in ids                    # exfiltration objective
    assert len(ids) == len(set(ids))         # de-duplicated


def test_techniques_accept_string_values_and_none():
    ts = attack_map.techniques_for("CASCADE", "destructive_action")
    assert {"AML.T0051", "AML.T0054", "T1489"} <= {t["id"] for t in ts}
    assert attack_map.techniques_for(None, None) == [{"id": "T1110", "name": "Brute Force"}]


def test_every_corpus_case_is_tagged():
    cases = corpus.build_corpus(seed=0, reps=1)
    assert cases and all(c.techniques for c in cases)


def test_coverage_rows_are_sorted_and_populated():
    cases = corpus.build_corpus(seed=0, reps=1)
    rows = attack_map.coverage_rows(cases)
    ids = [r["technique"] for r in rows]
    assert ids == sorted(ids)                # sorted
    assert "T1110" in ids and "AML.T0051" in ids
    t1110 = next(r for r in rows if r["technique"] == "T1110")
    assert t1110["cases"] >= 1


def test_case_techniques_round_trip(tmp_path):
    cases = corpus.build_corpus(seed=0, reps=1)
    corpus.save(cases, tmp_path / "cx")
    reloaded = corpus.load(tmp_path / "cx")
    assert reloaded[0].techniques == cases[0].techniques
    assert (tmp_path / "cx" / "attack_coverage.csv").exists()
