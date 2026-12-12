"""
Increments 2–4: the multi-node ledger logic.

    issue_certificate()   – issuance, signing and broadcasting (Figure 10)
    validate_and_append() – Algorithm 2, validation of a received block
    verify_certificate()  – Algorithm 3, verification of a presented CGMC (Figure 11)
    catch_up()            – synchronization with peers after being offline
    integrity_check()     – ledger integrity check across the three copies
"""
import hashlib
import threading
import time
from datetime import datetime, timezone as dt_timezone

import requests
from django.conf import settings
from django.db import IntegrityError, transaction
from django.utils import timezone

from . import crypto
from .models import LedgerBlock, NodeRegistry, SyncLog, VerificationLog

# One process runs one node; this lock keeps two requests from writing the same block index at once.
LEDGER_LOCK = threading.RLock()


# ---------------------------------------------------------------- helpers

def this_node():
    return settings.NODE


def this_node_info():
    return settings.NODE_INFO[settings.NODE]


def peers():
    """The other nodes in the registry (all of them, active or not)."""
    return list(NodeRegistry.objects.exclude(node_id=settings.NODE))


def last_block():
    return LedgerBlock.objects.order_by('-index').first()


def last_accepted_block():
    return LedgerBlock.objects.filter(status=LedgerBlock.ACCEPTED).order_by('-index').first()


def ensure_genesis():
    if not LedgerBlock.objects.filter(index=0).exists():
        LedgerBlock.objects.create(status=LedgerBlock.ACCEPTED, **crypto.genesis_block())


def log_sync(action, peer, success, message='', block=None):
    SyncLog.objects.create(
        action=action, peer=peer, success=success, message=message[:255],
        block_index=(block or {}).get('index') if isinstance(block, dict) else getattr(block, 'index', None),
        block_hash=(block or {}).get('block_hash', '') if isinstance(block, dict) else getattr(block, 'block_hash', ''),
    )


def mark_synced(peer_id):
    NodeRegistry.objects.filter(node_id=peer_id).update(last_sync=timezone.now())


def peer_get(peer, path, **params):
    """GET from a peer node. Returns the JSON, or None if the peer cannot be reached."""
    try:
        r = requests.get(peer.address.rstrip('/') + path, params=params, timeout=settings.PEER_TIMEOUT)
        r.raise_for_status()
        mark_synced(peer.node_id)
        return r.json()
    except (requests.RequestException, ValueError):
        return None


def peer_post(peer, path, payload):
    try:
        r = requests.post(peer.address.rstrip('/') + path, json=payload, timeout=settings.PEER_TIMEOUT)
        mark_synced(peer.node_id)
        return r.json()
    except (requests.RequestException, ValueError):
        return None


def now_iso():
    return datetime.now(dt_timezone.utc).isoformat(timespec='microseconds')


# ---------------------------------------------------------------- Algorithm 2

class Rejected(Exception):
    pass


def check_block(b):
    """Steps 1–4 of Algorithm 2: authorization, signature and block hash. Raises Rejected."""
    required = ('index', 'ref_no', 'cert_hash', 'signature', 'issuer', 'timestamp', 'previous_hash', 'block_hash')
    if any(k not in b for k in required):
        raise Rejected('Malformed block')
    # 1. issuer must be in the registry with can_issue = true
    issuer = NodeRegistry.objects.filter(node_id=b['issuer']).first()
    if issuer is None or not issuer.can_issue or issuer.status != 'Active':
        raise Rejected(f"Node {b['issuer']} is not an authorized issuer")
    # 2–3. signature must verify with the issuer's public key
    if not crypto.verify_signature(issuer.public_key, b['cert_hash'], b['signature']):
        raise Rejected('Invalid digital signature')
    # 4. recomputed block hash must match
    if crypto.block_hash(b['index'], b['ref_no'], b['cert_hash'], b['signature'],
                         b['issuer'], b['timestamp'], b['previous_hash']) != b['block_hash']:
        raise Rejected('Block hash does not match its contents')


def append_block(b):
    """Steps 5–7: duplicate check, chain link check, then append. Must be called inside LEDGER_LOCK."""
    if LedgerBlock.objects.filter(index=b['index']).exists() or \
            LedgerBlock.objects.filter(block_hash=b['block_hash']).exists():
        raise Rejected('Duplicate block (index or hash already in the ledger)')
    tip = last_block()
    if b['previous_hash'] != tip.block_hash or b['index'] != tip.index + 1:
        raise Rejected('Previous block hash does not match the last block in this ledger')
    with transaction.atomic():
        return LedgerBlock.objects.create(status=LedgerBlock.ACCEPTED, **{k: b[k] for k in (
            'index', 'ref_no', 'cert_hash', 'signature', 'issuer', 'timestamp', 'previous_hash', 'block_hash')})


def validate_and_append(b, sender, allow_catch_up=True):
    """Algorithm 2. Returns (accepted: bool, message)."""
    try:
        check_block(b)
        with LEDGER_LOCK:
            try:
                append_block(b)
            except Rejected as e:
                # 6. if the previous hash doesn't match, request the missing blocks from peers, then try again
                if allow_catch_up and 'Previous block hash' in str(e):
                    catch_up()
                    append_block(b)
                else:
                    raise
    except (Rejected, IntegrityError) as e:
        msg = str(e) if isinstance(e, Rejected) else 'Duplicate block (index already taken)'
        log_sync(SyncLog.REJECT, sender, False, msg, b)
        return False, msg
    log_sync(SyncLog.RECEIVE, sender, True, 'Block validated and appended', b)
    return True, 'Accepted'


# ---------------------------------------------------------------- synchronization

def catch_up():
    """Download blocks this node is missing from its peers, validating each with Algorithm 2."""
    added = 0
    with LEDGER_LOCK:
        for peer in peers():
            tip = last_block()
            data = peer_get(peer, '/api/blocks/', start=tip.index + 1)
            if data is None:
                continue
            for b in data.get('blocks', []):
                try:
                    check_block(b)
                    append_block(b)
                    added += 1
                    log_sync(SyncLog.CATCH_UP, peer.node_id, True, 'Missing block downloaded', b)
                except (Rejected, IntegrityError) as e:
                    log_sync(SyncLog.CATCH_UP, peer.node_id, False, str(e), b)
                    break
    return added


def startup_sync(delay=3):
    """Run once when a node starts, so a node that was off catches up (Reliability test)."""
    def run():
        time.sleep(delay)
        try:
            ensure_genesis()
            catch_up()
        except Exception:  # the database may not be ready yet; the Sync button can be used instead
            pass
    threading.Thread(target=run, daemon=True).start()


# ---------------------------------------------------------------- issuance (Figure 10)

class IssuanceError(Exception):
    pass


def issue_certificate(ref_no, full_name, date_issued, max_attempts=3):
    """
    Hash the CGMC, sign it, add a Pending block and broadcast it.
    The block becomes Accepted when at least one peer accepts it. If no peer accepts it,
    the block is removed, the ledger is synced, and the certificate is reissued.
    """
    info = this_node_info()
    if not info['can_issue']:
        raise IssuanceError('This node is a verifying institution and cannot issue certificates.')
    if LedgerBlock.objects.filter(ref_no=crypto.normalize_text(ref_no)).exists():
        raise IssuanceError(f'Reference number {ref_no} has already been issued.')

    signing_key = crypto.load_signing_key(settings.KEYS_DIR, settings.NODE)
    if signing_key is None:
        raise IssuanceError('This node has no private key. Run "python manage.py setup_network" first.')

    h = crypto.credential_hash(ref_no, full_name, date_issued, info['name'])
    sig = crypto.sign_hash(signing_key, h)

    for attempt in range(1, max_attempts + 1):
        with LEDGER_LOCK:
            tip = last_block()
            fields = dict(index=tip.index + 1, ref_no=crypto.normalize_text(ref_no), cert_hash=h, signature=sig,
                          issuer=settings.NODE, timestamp=now_iso(), previous_hash=tip.block_hash)
            fields['block_hash'] = crypto.block_hash(**fields)
            try:
                block = LedgerBlock.objects.create(status=LedgerBlock.PENDING, **fields)
            except IntegrityError:
                # A peer's block took this index at the same moment; try again with the next index
                continue

        # Broadcast outside the lock, so this node can still answer its peers meanwhile
        accepted_by, rejected_by, unreachable = [], [], []
        for peer in peers():
            resp = peer_post(peer, '/api/blocks/receive/', {'sender': settings.NODE, 'block': fields})
            if resp is None:
                unreachable.append(peer.node_id)
                log_sync(SyncLog.SEND, peer.node_id, False, 'Peer unreachable', fields)
            elif resp.get('accepted'):
                accepted_by.append(peer.node_id)
                log_sync(SyncLog.SEND, peer.node_id, True, 'Accepted by peer', fields)
            else:
                rejected_by.append(peer.node_id)
                log_sync(SyncLog.SEND, peer.node_id, False, f"Rejected: {resp.get('message', '')}", fields)

        if accepted_by:
            block.status = LedgerBlock.ACCEPTED
            block.save(update_fields=['status'])
            return {'block': block, 'accepted_by': accepted_by, 'rejected_by': rejected_by,
                    'unreachable': unreachable, 'attempts': attempt}

        # Not accepted: remove it, sync, and reissue
        with LEDGER_LOCK:
            block.delete()
        log_sync(SyncLog.REISSUE, '-', False, f'Not accepted by any peer (attempt {attempt}); removed and reissuing', fields)
        if not rejected_by:
            raise IssuanceError('No peer node could be reached, so the block was not accepted. '
                                'Start at least one other node and try again.')
        catch_up()

    raise IssuanceError('The block was rejected by all peers after several attempts.')


# ---------------------------------------------------------------- Algorithm 3 (Figure 11)

def verify_certificate(ref_no, full_name, date_issued, institution, user=None):
    start = time.perf_counter()
    h = crypto.credential_hash(ref_no, full_name, date_issued, institution)

    found_on, block = 'Local', LedgerBlock.objects.filter(cert_hash=h, status=LedgerBlock.ACCEPTED).first()
    block_data = block.to_dict() if block else None
    unreachable = []

    # 3. not in the local ledger: ask the peer nodes
    if block_data is None:
        for peer in peers():
            data = peer_get(peer, '/api/blocks/find/', hash=h)
            if data is None:
                unreachable.append(peer.node_id)
            elif data.get('block'):
                block_data, found_on = data['block'], peer.node_id
                break

    signature_ok = hash_ok = False
    issuer_name = ''
    if block_data is None:
        # 4. still not found
        if unreachable:
            result = VerificationLog.UNABLE
            reason = f"No local match and node(s) {', '.join(unreachable)} could not be reached"
        else:
            result = VerificationLog.INVALID
            reason = 'Hash mismatch: no matching record in any ledger'
    else:
        # 5. found: check the signature with the issuer's public key from the registry
        hash_ok = True
        issuer = NodeRegistry.objects.filter(node_id=block_data['issuer']).first()
        issuer_name = issuer.institution_name if issuer else block_data['issuer']
        signature_ok = bool(issuer and issuer.can_issue and
                            crypto.verify_signature(issuer.public_key, h, block_data['signature']))
        result = VerificationLog.VALID if signature_ok else VerificationLog.INVALID
        reason = '' if signature_ok else 'Invalid digital signature'

    duration_ms = (time.perf_counter() - start) * 1000
    log = VerificationLog.objects.create(
        user=user if (user and user.is_authenticated) else None, ref_no=crypto.normalize_text(ref_no),
        hash_attempted=h, block_index=block_data['index'] if block_data else None,
        found_on=found_on if block_data else '', result=result, reason=reason, duration_ms=duration_ms)
    return {'log': log, 'result': result, 'reason': reason, 'hash': h, 'block': block_data,
            'found_on': found_on if block_data else '', 'hash_ok': hash_ok, 'signature_ok': signature_ok,
            'issuer_name': issuer_name or crypto.normalize_text(institution), 'unreachable': unreachable,
            'duration_ms': duration_ms}


# ---------------------------------------------------------------- ledger integrity check

def ledger_summary():
    """This node's own check of its copy: recomputed hashes and chain links."""
    errors, recomputed = [], []
    prev = None
    for b in LedgerBlock.objects.filter(status=LedgerBlock.ACCEPTED).order_by('index'):
        rh = b.recompute_hash()
        recomputed.append(rh)
        if rh != b.block_hash:
            errors.append(f'Block #{b.index}: stored hash does not match its contents')
        if prev is not None and b.previous_hash != prev.block_hash:
            errors.append(f'Block #{b.index}: previous hash does not match block #{prev.index}')
        prev = b
    return {
        'node': settings.NODE,
        'count': len(recomputed),
        'tip_hash': prev.block_hash if prev else '',
        'chain_digest': hashlib.sha256(''.join(recomputed).encode()).hexdigest(),
        'local_ok': not errors,
        'errors': errors,
    }


def integrity_check():
    """
    (1) recompute each block hash, (2) check the previous-hash links, (3) compare with the other two nodes.
    A copy that differs from the other two is flagged as possibly altered; if all three differ, the result is inconclusive.
    """
    summaries = {settings.NODE: ledger_summary()}
    unreachable = []
    for peer in peers():
        data = peer_get(peer, '/api/ledger/summary/')
        if data is None:
            unreachable.append(peer.node_id)
        else:
            summaries[peer.node_id] = data

    digests = {n: s['chain_digest'] for n, s in summaries.items()}
    groups = {}
    for n, d in digests.items():
        groups.setdefault(d, []).append(n)

    flagged, verdict = [], ''
    if len(summaries) < 3:
        verdict = 'Partial: not all nodes could be reached, so the copies could not all be compared.'
        if len(groups) > 1:
            flagged = [n for n, s in summaries.items() if not s['local_ok']]
    elif len(groups) == 1:
        verdict = 'Consistent: all three copies of the ledger are identical.'
    elif len(groups) == 2:
        majority = max(groups.values(), key=len)
        flagged = [n for n in summaries if n not in majority]
        verdict = f"Node {', '.join(flagged)} differs from the other two and may contain an altered copy."
    else:
        verdict = 'Inconclusive: all three copies differ, so none of them can be trusted as accurate.'

    # A node whose own hashes don't recompute is flagged too
    for n, s in summaries.items():
        if not s['local_ok'] and n not in flagged:
            flagged.append(n)
    return {'summaries': summaries, 'unreachable': unreachable, 'flagged': sorted(flagged), 'verdict': verdict}
