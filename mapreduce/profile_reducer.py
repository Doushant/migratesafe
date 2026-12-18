#!/usr/bin/env python3
"""Hadoop Streaming reducer: sum the counts per infotype (input arrives sorted by key)."""
import sys

current, total = None, 0
for line in sys.stdin:
    key, value = line.rstrip("\n").split("\t")
    if key != current:
        if current is not None:
            print(f"{current}\t{total}")
        current, total = key, 0
    total += int(value)
if current is not None:
    print(f"{current}\t{total}")
