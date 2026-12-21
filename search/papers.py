# Compatibility entry used by earlier installations.
from pathlib import Path
import runpy

if __name__ == '__main__':
    runpy.run_path(str(Path(__file__).resolve().parents[1] / 'pi-context' / 'papers.py'),
                   run_name='__main__')
