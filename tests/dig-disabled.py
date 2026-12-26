#!/usr/bin/env python3
"""testssl resolver marker used only with --nodns none and --ip <lab IP>."""
import sys

print('dig compatibility marker; DNS lookups are disabled for this G03 test')
sys.exit(0)
