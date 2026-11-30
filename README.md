# APIProbe

Automated API security testing: feed it a Postman Collection or OpenAPI spec and it probes for BOLA/IDOR, BFLA, Mass Assignment, JWT issues and missing rate limiting.

> **Legal notice:** use only on targets you own or have explicit written permission to test (e.g. crAPI, VAmPI, Juice Shop).

## Status
Week 1: parsers (OpenAPI + Postman) done. Test engine coming next.

## Quick start
```bash
pip install -e ".[dev]"
apiprobe parse tests/data/sample_postman.json
pytest
```
