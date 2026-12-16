#!/usr/bin/env python
# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT
# by Leelsey (le@elsey.me.uk) - https://leelsey.me.uk

"""artexboard management commands."""

import os
import sys


def main():
    os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings')
    from django.core.management import execute_from_command_line
    execute_from_command_line(sys.argv)


if __name__ == '__main__':
    main()
