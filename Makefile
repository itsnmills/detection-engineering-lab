YEAR := 2026
# sigma-cli from requirements-dev.txt, e.g. `make convert SIGMA=.venv/bin/sigma`
SIGMA ?= sigma

.PHONY: test simulate detect convert splunk

test:
	python3 tests/run_tests.py

# Regenerate the synthetic attack log, run the rules over it, save alerts.
simulate:
	python3 simulation/generate_logs.py --out-dir simulation/output
	python3 -m detlab.detect --rules rules --logs simulation/output/auth.log --year $(YEAR) --format json > simulation/output/alerts.json
	python3 -m detlab.detect --rules rules --logs simulation/output/auth.log --year $(YEAR) > simulation/output/alerts.txt

# Run the rules over any log: make detect LOG=/path/to/auth.log
detect:
	python3 -m detlab.detect --rules rules --logs $(LOG) --year $(YEAR)

# Validate the rules with sigma-cli, then convert them to Splunk SPL through the lab pipeline.
# Point sigma at the rules directory (not single files): the correlation rule references
# its base rule by name, which only resolves when both are loaded together.
convert:
	$(SIGMA) check rules
	rm -rf conversion/splunk
	$(SIGMA) convert -t splunk -p pipelines/lab_linux_auth_splunk.yml -od conversion/splunk -ot '{stem}.spl' rules

# Run every query in conversion/splunk and splunk/tuned on a throwaway Splunk container (needs Docker).
# Writes splunk/last_run.txt. See "Running the queries in Splunk" in the README.
splunk:
	bash splunk/run_splunk_check.sh
