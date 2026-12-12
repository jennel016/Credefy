"""
Node-to-node API. Other nodes call these over HTTP with the Requests library.
Plain HTTP and no authentication between nodes, as stated in the Scope and Limitation.
"""
import json

from django.conf import settings
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST

from . import services
from .models import LedgerBlock


@require_GET
def ping(request):
    tip = services.last_accepted_block()
    return JsonResponse({
        'node': settings.NODE,
        'institution': services.this_node_info()['name'],
        'count': LedgerBlock.objects.filter(status=LedgerBlock.ACCEPTED).count(),
        'tip_hash': tip.block_hash if tip else '',
    })


@require_GET
def blocks_from(request):
    """Accepted blocks from a given index onward (used for catch-up)."""
    try:
        start = int(request.GET.get('start', 0))
    except ValueError:
        start = 0
    blocks = LedgerBlock.objects.filter(status=LedgerBlock.ACCEPTED, index__gte=start).order_by('index')[:500]
    return JsonResponse({'node': settings.NODE, 'blocks': [b.to_dict() for b in blocks]})


@require_GET
def find_block(request):
    """Look up a certificate hash in this node's ledger (step 3 of Algorithm 3)."""
    b = LedgerBlock.objects.filter(cert_hash=request.GET.get('hash', ''), status=LedgerBlock.ACCEPTED).first()
    return JsonResponse({'node': settings.NODE, 'block': b.to_dict() if b else None})


@csrf_exempt
@require_POST
def receive_block(request):
    """A peer broadcasts a new block here; it is checked with Algorithm 2."""
    try:
        payload = json.loads(request.body)
        block, sender = payload['block'], str(payload.get('sender', '?'))
    except (ValueError, KeyError, TypeError):
        return JsonResponse({'accepted': False, 'message': 'Malformed request'}, status=400)
    accepted, message = services.validate_and_append(block, sender)
    return JsonResponse({'node': settings.NODE, 'accepted': accepted, 'message': message})


@require_GET
def ledger_summary(request):
    return JsonResponse(services.ledger_summary())
