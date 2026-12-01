import io
import json
import sys

from agentshield.__main__ import main
from agentshield.scanner import LIMIT


def test_cli_bounds_stdin_and_preserves_truncation(monkeypatch, capsys):
    stream = io.StringIO("x" * (LIMIT + 100))
    monkeypatch.setattr(sys, "stdin", stream)
    monkeypatch.setattr(sys, "argv", ["agentshield", "scan"])

    main()

    report = json.loads(capsys.readouterr().out)
    assert report["truncated"] is True
    assert len(report["text"]) == LIMIT
    assert stream.tell() == LIMIT + 1
