import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from skill_trojan_hunter.scanner import scan

FIX = os.path.join(os.path.dirname(__file__), "fixtures")

def test_clean_skill_is_green():
    assert scan(os.path.join(FIX, "clean-skill"))["verdict"] == "GREEN"

def test_evil_skill_is_red():
    result = scan(os.path.join(FIX, "evil-skill"))
    assert result["verdict"] == "RED"
    assert result["findings"], "red verdict must carry evidence"
