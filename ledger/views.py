import csv
from datetime import datetime
from functools import wraps

from django import forms
from django.conf import settings
from django.contrib import messages
from django.contrib.auth import update_session_auth_hash
from django.contrib.auth.decorators import login_required
from django.contrib.auth.forms import PasswordChangeForm
from django.contrib.sessions.models import Session
from django.core.paginator import Paginator
from django.db.models import Avg, Count, Q
from django.http import Http404, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from . import crypto, services
from .models import LedgerBlock, NodeRegistry, SyncLog, User, VerificationLog


# ---------------------------------------------------------------- access control

def role_required(*roles):
    def deco(view):
        @wraps(view)
        @login_required
        def wrapper(request, *args, **kwargs):
            if request.user.role not in roles:
                messages.error(request, 'Your role does not have access to that page.')
                return redirect('dashboard')
            return view(request, *args, **kwargs)
        return wrapper
    return deco


ISSUERS = (User.ADMIN, User.ISSUER)
ADMINS = (User.ADMIN,)


def node_can_issue():
    return settings.NODE_INFO[settings.NODE]['can_issue']


def parse_ts(ts):
    try:
        return timezone.localtime(datetime.fromisoformat(ts))
    except (ValueError, TypeError):
        return None


# ---------------------------------------------------------------- forms

DATE_WIDGET = forms.DateInput(attrs={'type': 'date'})


class Styled:
    """Adds Bootstrap classes to every field."""
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for f in self.fields.values():
            f.widget.attrs['class'] = 'form-select' if isinstance(f.widget, forms.Select) else 'form-control'


class IssueForm(Styled, forms.Form):
    credential_type = forms.ChoiceField(choices=[('CGMC', 'Certificate of Good Moral Character')])
    ref_no = forms.CharField(label='Reference Number', max_length=50)
    full_name = forms.CharField(label="Recipient's Full Name", max_length=150)
    date_issued = forms.DateField(label='Date Issued', widget=DATE_WIDGET)


class VerifyForm(Styled, forms.Form):
    ref_no = forms.CharField(label='Credential Reference Number', max_length=50)
    full_name = forms.CharField(label="Recipient's Full Name", max_length=150)
    date_issued = forms.DateField(label='Date Issued', widget=DATE_WIDGET)
    institution = forms.ChoiceField(label='Issuing Institution')

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        issuers = [(i['name'], i['name']) for i in settings.NODE_INFO.values() if i['can_issue']]
        self.fields['institution'].choices = issuers


class NewUserForm(Styled, forms.Form):
    username = forms.CharField(max_length=150)
    first_name = forms.CharField(label='First name', max_length=150, required=False)
    last_name = forms.CharField(label='Last name', max_length=150, required=False)
    email = forms.EmailField(required=False)
    role = forms.ChoiceField(choices=User.ROLE_CHOICES)
    password = forms.CharField(widget=forms.PasswordInput, min_length=8)

    def clean_username(self):
        u = self.cleaned_data['username']
        if User.objects.filter(username=u).exists():
            raise forms.ValidationError('That username is already taken.')
        return u


class StyledPasswordChangeForm(Styled, PasswordChangeForm):
    pass


class ProfileForm(Styled, forms.ModelForm):
    class Meta:
        model = User
        fields = ['first_name', 'last_name', 'email']


# ---------------------------------------------------------------- dashboard

@login_required
def dashboard(request):
    services.ensure_genesis()
    logs = VerificationLog.objects.all()
    stats = {
        'issued': LedgerBlock.objects.filter(issuer=settings.NODE, status=LedgerBlock.ACCEPTED).count(),
        'blocks': LedgerBlock.objects.filter(status=LedgerBlock.ACCEPTED).count(),
        'verifications': logs.count(),
        'valid': logs.filter(result=VerificationLog.VALID).count(),
        'invalid': logs.filter(result=VerificationLog.INVALID).count(),
        'avg_ms': logs.aggregate(a=Avg('duration_ms'))['a'],
    }
    return render(request, 'ledger/dashboard.html', {
        'stats': stats,
        'recent_verifications': logs.select_related('user')[:6],
        'recent_blocks': LedgerBlock.objects.exclude(index=0).order_by('-index')[:6],
        'nodes': node_statuses(),
        'active': 'dashboard',
    })


def node_statuses():
    rows = []
    for n in NodeRegistry.objects.all():
        if n.node_id == settings.NODE:
            online, count = True, LedgerBlock.objects.filter(status=LedgerBlock.ACCEPTED).count()
        else:
            data = services.peer_get(n, '/api/ping/')
            online, count = data is not None, (data or {}).get('count')
            n.refresh_from_db(fields=['last_sync'])
        rows.append({'node': n, 'online': online, 'count': count, 'is_self': n.node_id == settings.NODE})
    return rows


# ---------------------------------------------------------------- issuance

@role_required(*ISSUERS)
def issue(request):
    if not node_can_issue():
        messages.error(request, 'This node is a verifying institution and cannot issue certificates.')
        return redirect('dashboard')
    form = IssueForm(request.POST or None)
    if request.method == 'POST' and form.is_valid():
        d = form.cleaned_data
        try:
            outcome = services.issue_certificate(d['ref_no'], d['full_name'], d['date_issued'])
        except services.IssuanceError as e:
            messages.error(request, str(e))
        else:
            b = outcome['block']
            # The holder's name is kept only in this browser session, for printing; it is not stored in the ledger.
            request.session[f'print_{b.index}'] = {
                'ref_no': d['ref_no'], 'full_name': d['full_name'], 'date_issued': d['date_issued'].isoformat()}
            request.session[f'outcome_{b.index}'] = {k: outcome[k] for k in
                                                     ('accepted_by', 'rejected_by', 'unreachable', 'attempts')}
            return redirect('issue_done', index=b.index)
    return render(request, 'ledger/issue.html', {'form': form, 'active': 'issue'})


@role_required(*ISSUERS)
def issue_done(request, index):
    block = get_object_or_404(LedgerBlock, index=index, issuer=settings.NODE)
    return render(request, 'ledger/issue_done.html', {
        'blk': block, 'ts': parse_ts(block.timestamp),
        'outcome': request.session.get(f'outcome_{index}', {}),
        'can_print': f'print_{index}' in request.session,
        'institution': settings.NODE_INFO[settings.NODE]['name'], 'active': 'issue'})


@role_required(*ISSUERS)
def issue_print(request, index):
    block = get_object_or_404(LedgerBlock, index=index, issuer=settings.NODE)
    details = request.session.get(f'print_{index}')
    if not details:
        raise Http404('The certificate details are only available right after issuance.')
    return render(request, 'ledger/print.html', {
        'block': block, 'd': details, 'date': datetime.fromisoformat(details['date_issued']).date(),
        'institution': settings.NODE_INFO[settings.NODE]['name'], 'institution_type': settings.NODE_INFO[settings.NODE]['type']})


@login_required
def records(request):
    qs = LedgerBlock.objects.filter(issuer=settings.NODE).order_by('-index')
    q = request.GET.get('q', '').strip()
    if q:
        qs = qs.filter(Q(ref_no__icontains=q) | Q(cert_hash__icontains=q))
    page = Paginator(qs, 10).get_page(request.GET.get('page'))
    for b in page:
        b.ts = parse_ts(b.timestamp)
    return render(request, 'ledger/records.html', {'page': page, 'q': q, 'active': 'records',
                                                   'can_issue': node_can_issue()})


# ---------------------------------------------------------------- verification

@login_required
def verify(request):
    form = VerifyForm(request.POST or None)
    if request.method == 'POST' and form.is_valid():
        d = form.cleaned_data
        res = services.verify_certificate(d['ref_no'], d['full_name'], d['date_issued'], d['institution'], request.user)
        return redirect('verify_result', log_id=res['log'].id)
    return render(request, 'ledger/verify.html', {'form': form, 'active': 'verify'})


@login_required
def verify_result(request, log_id):
    log = get_object_or_404(VerificationLog, id=log_id)
    block, issuer_name = None, ''
    if log.block_index is not None:
        block = LedgerBlock.objects.filter(index=log.block_index).first()
    if block:
        reg = NodeRegistry.objects.filter(node_id=block.issuer).first()
        issuer_name = reg.institution_name if reg else block.issuer
    return render(request, 'ledger/verify_result.html', {
        'log': log, 'blk': block, 'issuer_name': issuer_name,
        'hash_ok': log.block_index is not None, 'signature_ok': log.result == VerificationLog.VALID,
        'active': 'verify'})


# ---------------------------------------------------------------- ledger explorer

@login_required
def ledger(request):
    qs = LedgerBlock.objects.order_by('-index')
    q = request.GET.get('q', '').strip()
    if q:
        qs = qs.filter(Q(ref_no__icontains=q) | Q(block_hash__icontains=q) | Q(cert_hash__icontains=q))
    page = Paginator(qs, 10).get_page(request.GET.get('page'))
    for b in page:
        b.ts = parse_ts(b.timestamp)
    tip = services.last_accepted_block()
    return render(request, 'ledger/ledger.html', {
        'page': page, 'q': q, 'active': 'ledger',
        'total': LedgerBlock.objects.filter(status=LedgerBlock.ACCEPTED).count(), 'tip': tip})


@login_required
def block_detail(request, index):
    block = get_object_or_404(LedgerBlock, index=index)
    reg = NodeRegistry.objects.filter(node_id=block.issuer).first()
    neighbours = LedgerBlock.objects.filter(index__gte=max(0, index - 2), index__lte=index + 2).order_by('index')
    return render(request, 'ledger/block.html', {
        'blk': block, 'ts': parse_ts(block.timestamp), 'reg': reg,
        'hash_ok': block.recompute_hash() == block.block_hash,
        'sig_ok': block.is_genesis or bool(reg and crypto.verify_signature(reg.public_key, block.cert_hash, block.signature)),
        'neighbours': neighbours, 'active': 'ledger'})


@login_required
def search(request):
    from urllib.parse import urlencode
    from django.urls import reverse
    return redirect(reverse('ledger') + '?' + urlencode({'q': request.GET.get('q', '').strip()}))


# ---------------------------------------------------------------- network

@login_required
def nodes(request):
    return render(request, 'ledger/nodes.html', {'nodes': node_statuses(), 'active': 'nodes'})


@login_required
@require_POST
def sync_now(request):
    added = services.catch_up()
    messages.success(request, f'Synchronization finished: {added} missing block(s) downloaded.')
    return redirect('nodes')


@login_required
def integrity(request):
    return render(request, 'ledger/integrity.html', {'report': services.integrity_check(), 'active': 'nodes'})


# ---------------------------------------------------------------- users and profile

@role_required(*ADMINS)
def users(request):
    form = NewUserForm(request.POST or None)
    if request.method == 'POST' and form.is_valid():
        d = form.cleaned_data
        User.objects.create_user(d['username'], d['email'], d['password'], first_name=d['first_name'],
                                 last_name=d['last_name'], role=d['role'])
        messages.success(request, f"User {d['username']} created.")
        return redirect('users')
    return render(request, 'ledger/users.html', {
        'users': User.objects.order_by('username'), 'form': form, 'active': 'users',
        'institution': settings.NODE_INFO[settings.NODE]['name'], 'show_form': request.method == 'POST'})


@role_required(*ADMINS)
@require_POST
def user_toggle(request, user_id):
    u = get_object_or_404(User, id=user_id)
    if u == request.user:
        messages.error(request, 'You cannot disable your own account.')
    else:
        u.is_active = not u.is_active
        u.save(update_fields=['is_active'])
        messages.success(request, f"{u.username} {'reactivated' if u.is_active else 'disabled'}.")
    return redirect('users')


@login_required
def profile(request):
    pform = ProfileForm(instance=request.user)
    wform = StyledPasswordChangeForm(request.user)
    if request.method == 'POST':
        if 'save_profile' in request.POST:
            pform = ProfileForm(request.POST, instance=request.user)
            if pform.is_valid():
                pform.save()
                messages.success(request, 'Profile updated.')
                return redirect('profile')
        elif 'change_password' in request.POST:
            wform = StyledPasswordChangeForm(request.user, request.POST)
            if wform.is_valid():
                user = wform.save()
                update_session_auth_hash(request, user)
                messages.success(request, 'Password changed.')
                return redirect('profile')
    return render(request, 'ledger/profile.html', {
        'pform': pform, 'wform': wform, 'active': 'profile',
        'institution': settings.NODE_INFO[settings.NODE]['name']})


@login_required
@require_POST
def logout_all(request):
    uid = str(request.user.pk)
    for s in Session.objects.filter(expire_date__gte=timezone.now()):
        if s.get_decoded().get('_auth_user_id') == uid:
            s.delete()
    return redirect('login')


# ---------------------------------------------------------------- test logs (for the evaluation results)

@role_required(*ADMINS)
def logs(request):
    vlogs = VerificationLog.objects.select_related('user')
    summary = vlogs.values('result').annotate(n=Count('id'), avg=Avg('duration_ms')).order_by('result')
    return render(request, 'ledger/logs.html', {
        'vlogs': vlogs[:50], 'slogs': SyncLog.objects.all()[:50], 'summary': summary, 'active': 'logs'})


@role_required(*ADMINS)
def logs_csv(request, kind):
    resp = HttpResponse(content_type='text/csv')
    resp['Content-Disposition'] = f'attachment; filename="node_{settings.NODE.lower()}_{kind}_logs.csv"'
    w = csv.writer(resp)
    if kind == 'verification':
        w.writerow(['id', 'created_at', 'user', 'ref_no', 'hash_attempted', 'block_index', 'found_on', 'result', 'reason', 'duration_ms'])
        for l in VerificationLog.objects.select_related('user').order_by('id'):
            w.writerow([l.id, timezone.localtime(l.created_at).isoformat(), l.user.username if l.user else '',
                        l.ref_no, l.hash_attempted, l.block_index, l.found_on, l.result, l.reason, round(l.duration_ms, 3)])
    elif kind == 'sync':
        w.writerow(['id', 'created_at', 'action', 'peer', 'block_index', 'block_hash', 'success', 'message'])
        for l in SyncLog.objects.order_by('id'):
            w.writerow([l.id, timezone.localtime(l.created_at).isoformat(), l.action, l.peer, l.block_index,
                        l.block_hash, l.success, l.message])
    else:
        raise Http404
    return resp
