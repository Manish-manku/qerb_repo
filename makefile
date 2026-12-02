.PHONY: mock test run
SCENARIO ?= clone_burst
POLICY ?= P3
mock:
	uvicorn mock_qrng.server:app --port 8008
test:
	python -m pytest -q
run:
	python -m qerb.cli --scenario $(SCENARIO) --policy $(POLICY)
