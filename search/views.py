# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django import forms
from django.contrib import admin
from django.contrib.admin.views.decorators import staff_member_required
from django.core.exceptions import PermissionDenied
from django.shortcuts import render
from django.views.decorators.http import require_GET

from runs.models import Run

from .rag import envelope, search

DEFAULT_HITS = 5
MAX_HITS = 50


class SearchForm(forms.Form):
    engagement = forms.ChoiceField()
    q = forms.CharField(label='Query', max_length=500)
    k = forms.IntegerField(label='Hits', min_value=1, max_value=MAX_HITS, initial=DEFAULT_HITS)
    context = forms.BooleanField(label='Show as model context', required=False)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        engagements = Run.objects.order_by('engagement').values_list('engagement', flat=True).distinct()
        self.fields['engagement'].choices = [(e, e) for e in engagements]


@require_GET
@staff_member_required
def search_view(request):
    """Search past findings of one engagement."""
    if not request.user.has_perm('runs.view_run'):
        raise PermissionDenied
    form = SearchForm(request.GET or None)
    hits, context = None, ''
    if form.is_valid():
        hits = search(form.cleaned_data['engagement'], form.cleaned_data['q'], form.cleaned_data['k'])
        if form.cleaned_data['context']:
            context = envelope(hits)
    return render(request, 'search/search.html', {
        **admin.site.each_context(request), 'title': 'Search findings', 'form': form, 'hits': hits,
        'envelope': context,
    })
