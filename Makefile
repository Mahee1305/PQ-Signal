# Local development shortcuts. Docker users do not need this file.

PYTHON := .venv/bin/python
export OQS_INSTALL_PATH := $(CURDIR)/.liboqs
LIBOQS_VERSION := 0.16.0

.PHONY: setup liboqs lint format typecheck test check server demo simulate bench proverif attacker device-a device-b

setup: liboqs
	python3 -m venv .venv
	$(PYTHON) -m pip install --upgrade pip
	$(PYTHON) -m pip install -r requirements-dev.txt

liboqs:
	rm -rf .build/liboqs
	git clone --depth 1 --branch $(LIBOQS_VERSION) https://github.com/open-quantum-safe/liboqs.git .build/liboqs
	cmake -S .build/liboqs -B .build/liboqs/build -DCMAKE_BUILD_TYPE=Release \
	  -DCMAKE_INSTALL_PREFIX=$(OQS_INSTALL_PATH) -DBUILD_SHARED_LIBS=ON -DOQS_USE_OPENSSL=OFF \
	  -DOQS_BUILD_ONLY_LIB=ON "-DOQS_MINIMAL_BUILD=KEM_ml_kem_768;KEM_ml_kem_1024;SIG_ml_dsa_87"
	cmake --build .build/liboqs/build -j8
	cmake --install .build/liboqs/build

lint:
	$(PYTHON) -m ruff check .

format:
	$(PYTHON) -m black .

typecheck:
	$(PYTHON) -m mypy

test:
	$(PYTHON) -m pytest

check: lint typecheck test
	$(PYTHON) -m black --check .

server:
	$(PYTHON) -m uvicorn server.app:create_default_app --factory --port 8000

demo:
	$(PYTHON) -m client.demo

simulate:
	$(PYTHON) -m simulator --all

bench:
	$(PYTHON) -m bench.bench

proverif:
	docker compose run --rm proverif

# The demo website: run each in its own terminal, after `make server`.
attacker:
	PQSIGNAL_SERVER_URL=http://127.0.0.1:8000 $(PYTHON) -m uvicorn ui.attacker_app:create_default_app --factory --port 8080

device-a:
	PQSIGNAL_SERVER_URL=http://127.0.0.1:8080/relay PQSIGNAL_STATE_DIR=ui_state/device_a \
	  $(PYTHON) -m uvicorn ui.device_app:create_default_app --factory --port 8081

device-b:
	PQSIGNAL_SERVER_URL=http://127.0.0.1:8080/relay PQSIGNAL_STATE_DIR=ui_state/device_b \
	  $(PYTHON) -m uvicorn ui.device_app:create_default_app --factory --port 8082
