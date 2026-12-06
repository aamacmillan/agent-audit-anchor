# Contributing

Issues and pull requests are welcome.

Run the checks from a checkout:

```bash
python -m pip install -e ".[dev]"
ruff check .
ruff format --check .
mypy
pytest
```

`pytest` skips tests marked `live`. Those tests submit a digest to a public
OpenTimestamps calendar. Run them with `pytest -m live` only when you intend
to use the network. They are not part of CI.

The log format and the proof bytes are compatibility surfaces. A change to
canonical JSON, the hash chain, the Merkle tree, or the `.ots` layout needs
a fixed test vector, not only a round trip through the same code.

Keep examples synthetic. Do not add secrets, credentials, or personal data.
