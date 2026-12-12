"""
Security test cases from Table 7. All three nodes must be running.

    python manage.py security_tests

Sends three bad blocks to each node and checks that every one is rejected:
  1. Node C (a verify-only node) tries to issue a block
  2. a block claiming to be from Node A but signed with the wrong key
  3. a correctly signed block whose block hash was altered
"""
import requests
from django.conf import settings
from django.core.management import BaseCommand
from nacl.signing import SigningKey

from ledger import crypto
from ledger.services import now_iso


def make_block(tip, issuer, signing_key, ref_no):
    h = crypto.credential_hash(ref_no, 'SECURITY TEST', '2026-01-01', 'TEST')
    f = dict(index=tip['count'], ref_no=ref_no, cert_hash=h, signature=crypto.sign_hash(signing_key, h),
             issuer=issuer, timestamp=now_iso(), previous_hash=tip['tip_hash'])
    f['block_hash'] = crypto.block_hash(**f)
    return f


class Command(BaseCommand):
    help = 'Run the Security test cases (Table 7) against all three nodes.'

    def handle(self, *args, **opts):
        key_a = crypto.load_signing_key(settings.KEYS_DIR, 'A')
        passed = total = 0
        for target, url in settings.NODE_URLS.items():
            try:
                tip = requests.get(url + '/api/ping/', timeout=3).json()
            except requests.RequestException:
                self.stdout.write(self.style.WARNING(f'Node {target} is not running; skipped.'))
                continue
            cases = [
                ('Node C issues a block', make_block(tip, 'C', SigningKey.generate(), 'SEC-NODE-C')),
                ('Block signed with a wrong key', make_block(tip, 'A', SigningKey.generate(), 'SEC-WRONG-KEY')),
            ]
            altered = make_block(tip, 'A', key_a, 'SEC-ALTERED-HASH')
            altered['block_hash'] = 'f' * 64
            cases.append(('Block with an altered block hash', altered))

            for name, block in cases:
                r = requests.post(url + '/api/blocks/receive/', json={'sender': 'TEST', 'block': block}, timeout=5).json()
                ok = not r.get('accepted')
                total += 1
                passed += ok
                status = self.style.SUCCESS('PASS rejected') if ok else self.style.ERROR('FAIL accepted')
                self.stdout.write(f'Node {target} | {name:<35} | {status} | {r.get("message")}')
        self.stdout.write(f'\n{passed}/{total} security cases passed. Each rejection is also recorded in sync_logs.')
