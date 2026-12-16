# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import json
import os
import tempfile


def write_json(path, data):
    """Replace path with data as JSON in one step, so a reader never sees half a file."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f'.{path.name}-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(data, f)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise
