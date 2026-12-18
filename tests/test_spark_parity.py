"""Spark and pandas must produce identical results.

Runs only where PySpark is installed (your VM):   python -m pytest -q tests/test_spark_parity.py
Compares per-table statistics, every record hash and the Merkle root. Ciphertexts
differ (fresh nonces) so the test compares hashes, which cover the plaintext.
"""
import pytest

pyspark = pytest.importorskip("pyspark")


def test_spark_matches_pandas(tmp_path, monkeypatch):
    monkeypatch.setenv("MS_KEY_DIR", str(tmp_path / "keys"))
    monkeypatch.setenv("MS_KEK_PASS", "unit-test-passphrase")
    monkeypatch.setenv("MS_AUDIT", "off")
    monkeypatch.setenv("MS_KEY_PROVIDER", "local")
    monkeypatch.delenv("MS_CURATED_URI", raising=False)
    from ms import etl, keys
    from ms.generator import generate
    from ms.manifest import read_hashes
    keys.init_keys()
    generate(400, tmp_path / "raw", seed=3, dirty=0.01)
    out_p, mp = etl.run("pandas", tmp_path / "raw", tmp_path / "b", batch_id="P")
    out_s, ms_ = etl.run("spark", tmp_path / "raw", tmp_path / "b", batch_id="S")
    strip = lambda t: {k: {x: v[x] for x in ("read", "duplicates_removed", "accepted", "quarantined", "reasons")}
                       for k, v in t.items()}
    assert strip(mp["tables"]) == strip(ms_["tables"])
    assert read_hashes(out_p) == read_hashes(out_s)
    assert mp["merkle_root"] == ms_["merkle_root"]
