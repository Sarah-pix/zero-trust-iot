PYTHON ?= python3

.PHONY: test sim demo check

test:
	$(PYTHON) -m unittest discover -s tests -p "test_*.py" -v

sim:
	$(PYTHON) -m security.attack_simulator

demo:
	./start_demo.sh

check: test sim
