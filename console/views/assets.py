# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Assets and companies. Asset secrets are masked before they reach a page; company scope may open sandbox
egress, so scope outside every open engagement is a guardrail change."""

from django import forms
from django.urls import reverse
from django.views.decorators.http import require_POST

from core.access import member, need
from core.pages import form_page

from ..forms import Plain, text_field
from ..pages import VIEW, act, guarded_page, live, may, perm, render, tidy
from ..services import data as svc
from .common import page_number

MANAGE = perm('manage_assets')
SHOWN = ('id', 'type', 'domain', 'root_domain', 'ip', 'port', 'url', 'service_name', 'page_title', 'status_code',
         'app_name', 'company_id')


@member
def asset_list(request):
    need(request, VIEW)
    g = request.GET
    kind, company, task, dsl = (g.get(k, '').strip()[:2000] for k in ('type', 'company', 'task', 'dsl'))
    page = page_number(request)
    r, error = live(lambda: svc.assets(kind, company, task, dsl, (page - 1) * 50))
    counts, _ = live(svc.asset_counts)
    r = tidy(r or {}, 300)
    rows = []
    for a in r.get('assets') or []:
        rows.append({'fields': [(k, a.get(k)) for k in SHOWN if a.get(k) not in (None, '', [])],
                     'id': a.get('id'), 'auth': len(a.get('auth') or [])})
    return render(request, 'console/data/assets.html', {
        'title': 'Assets', 'rows': rows, 'error': error, 'total': r.get('total') or 0, 'page': page,
        'more': page * 50 < (r.get('total') or 0), 'counts': sorted(tidy(counts or {}, 40).items()),
        'kind': kind, 'company': company, 'task': task, 'dsl': dsl, 'query': g.urlencode(),
        'can_manage': may(request, 'manage_assets')}, 'data')


@member
@require_POST
def asset_delete(request):
    need(request, MANAGE)
    picked = request.POST.getlist('pk')
    return act(request, lambda who: svc.delete_assets(who, picked), f'Deleted {len(picked)} asset(s).',
               reverse('console:assets'))


@member
def company_list(request):
    need(request, VIEW)
    rows, error = live(svc.companies)
    return render(request, 'console/data/companies.html', {
        'title': 'Companies', 'rows': tidy(rows or [], 300), 'error': error,
        'can_manage': may(request, 'manage_assets')}, 'data')


class CompanyForm(Plain):
    multiline = ('scope',)
    name = text_field('Name', 200)
    scope = text_field('Scope', 100000, required=False, rows=6,
                       help_text='One "<domain|ip|cidr|icp|keyword> <value>" per line.')

    def clean_scope(self):
        try:
            return svc.parse_scope(self.cleaned_data['scope'])
        except svc.ArtexError as exc:
            raise forms.ValidationError(str(exc)) from None


class ScopeForm(CompanyForm):
    name = None
    reset = forms.BooleanField(required=False, label='Replace the current scope')


def _back():
    return reverse('console:companies')


@member
def company_add(request):
    need(request, MANAGE)
    return guarded_page(request, 'Add a company', _back(), CompanyForm,
                        lambda who, d, reason: svc.create_company(who, d['name'], d['scope'], reason),
                        lambda d: svc.scope_rows_loosen(d['scope']), done='Added the company.',
                        intro='Company scope may open sandbox egress. Rows inside an open engagement are added '
                              'directly; anything else is a guardrail change.')


@member
def company_scope(request, company_id):
    need(request, MANAGE)
    return guarded_page(request, 'Add company scope', _back(), ScopeForm,
                        lambda who, d, reason: svc.add_company_scope(who, company_id, d['scope'], d['reset'], reason),
                        lambda d: svc.scope_rows_loosen(d['scope']), done='Saved the scope.',
                        facts=[('Company', company_id)])


class DeleteCompanyForm(forms.Form):
    delete_assets = forms.BooleanField(required=False, label='Also delete its assets')


@member
def company_delete(request, company_id):
    need(request, MANAGE)
    form = DeleteCompanyForm(request.POST or None)
    if request.method == 'POST' and form.is_valid():
        return act(request, lambda who: svc.delete_company(who, company_id, form.cleaned_data['delete_assets']),
                   'Deleted the company.', _back())
    return form_page(request, form, 'Delete the company', subject=f'Company {company_id}', back=_back(),
                     submit='Delete company', danger=True)

