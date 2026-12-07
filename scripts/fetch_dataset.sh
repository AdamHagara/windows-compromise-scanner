#!/usr/bin/env bash
# Download the EVTX-ATTACK-SAMPLES dataset (about 50 MB) into ./data.
set -euo pipefail
mkdir -p data
if [ ! -d data/EVTX-ATTACK-SAMPLES ]; then
  git clone --depth 1 https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES.git data/EVTX-ATTACK-SAMPLES
fi
echo "Dataset: data/EVTX-ATTACK-SAMPLES"
