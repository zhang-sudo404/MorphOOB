## Summary
What changed and why?

## Checklist
- [ ] No real target domains, IPs, cookies, HARs, `.env`, or secrets included
- [ ] Go tests pass (`cd go-core && go vet ./... && go test ./... -count=1`)
- [ ] Python tests pass (`python -m unittest discover -s python/tests -p "test_*.py"`)
- [ ] Offline benchmark passes (`python -m morphoob.benchmark`)
- [ ] Safety guardrails preserved (loopback control API, no target 3xx following, header redaction, deterministic triage)
- [ ] Documentation updated where behavior or CLI flags changed
