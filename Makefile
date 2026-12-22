# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Kairos Collusion Elevation Contributors

.PHONY: verify test clean

verify:
	bash scripts/verify_all.sh

test: verify

clean:
	rm -rf build dist out target node_modules python/__pycache__ *.tgz
	find . -maxdepth 4 \( -name '*.class' -o -name '*.o' -o -name '*.py[cod]' \) -delete 2>/dev/null || true
