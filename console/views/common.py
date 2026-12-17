# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT


def page_number(request):
    try:
        return max(1, min(int(request.GET.get('page') or 1), 10000))
    except ValueError:
        return 1
