import sys
sys.path.insert(0, 'backend')
from seeds import FULL_SEED_LIBRARY, QUICK_SEEDS
full = sum(len(v) for v in FULL_SEED_LIBRARY.values())
quick = sum(len(v) for v in QUICK_SEEDS.values())
print(f"Full seeds: {full}")
print(f"Quick seeds: {quick}")
print(f"Full scan max attempts (x3 mutations): {full * 3}")
print(f"Quick scan max attempts (x1 mutation): {quick}")
print(f"Continuous 5-round max attempts: {full * 3 * 5}")
