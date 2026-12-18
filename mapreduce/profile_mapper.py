#!/usr/bin/env python3
"""Hadoop Streaming mapper: independent row count per infotype in the raw zone.

Emits  <infotype>\t1  for every data line (header lines skipped). Hadoop sets the
name of the file being read in the environment, so the infotype comes from it.
The result is compared with the 'read' counts in the signed Spark manifest.
"""
import os
import sys

path = os.environ.get("mapreduce_map_input_file") or os.environ.get("map_input_file") or "unknown"
infotype = os.path.basename(path).split(".")[0]
for line in sys.stdin:
    if line.startswith("PERNR,") or not line.strip():
        continue
    print(f"{infotype}\t1")
