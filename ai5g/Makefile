# AI-5G Observability & Cybersecurity Platform — top-level convenience targets.

.PHONY: help install train test demo datapath clean

help:
	@echo "Targets:"
	@echo "  install    pip install -r requirements.txt"
	@echo "  train      train + persist AI models (data/models/)"
	@echo "  test       run the pytest suite"
	@echo "  demo       run the full platform + dashboard on :8080"
	@echo "  datapath   build the eBPF/XDP N6 datapath (Linux + clang/libbpf)"
	@echo "  clean      remove build/model artifacts"

install:
	pip install -r requirements.txt

train:
	python -m control_plane.ai.train

test:
	python -m pytest tests/ -q

demo:
	python -m scripts.run_demo

datapath:
	$(MAKE) -C datapath

clean:
	rm -rf data/models/*.joblib
	$(MAKE) -C datapath clean 2>/dev/null || true
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
