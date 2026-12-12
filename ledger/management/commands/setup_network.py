"""
Prepare all three nodes in one step:

    python manage.py setup_network            first-time setup
    python manage.py setup_network --reset    empty all three ledgers and logs (for a clean test run)

For each node database it creates the tables, the node registry, the genesis block and default users.
It also creates the Ed25519 key pairs of the issuing nodes in the keys folder.
"""
from django.conf import settings
from django.core.management import BaseCommand, call_command

from ledger import crypto
from ledger.models import LedgerBlock, NodeRegistry, SyncLog, User, VerificationLog

DEFAULT_PASSWORD = 'credefy2026'
PORTS = {'A': 8000, 'B': 8001, 'C': 8002}


class Command(BaseCommand):
    help = 'Create tables, keys, node registry, genesis block and default users for nodes A, B and C.'

    def add_arguments(self, parser):
        parser.add_argument('--reset', action='store_true', help='Delete all blocks and logs, then recreate the genesis block.')

    def handle(self, *args, **opts):
        # 1. key pairs for the issuing nodes (stored in files, not in the database)
        public_keys = {}
        for node_id, info in settings.NODE_INFO.items():
            if info['can_issue']:
                public_keys[node_id] = crypto.public_key_hex(crypto.load_or_create_signing_key(settings.KEYS_DIR, node_id))
                self.stdout.write(f'Key pair ready for Node {node_id}')

        for node_id in ('A', 'B', 'C'):
            db = f'node_{node_id.lower()}'
            self.stdout.write(self.style.MIGRATE_HEADING(f'\nNode {node_id} ({settings.DATABASES[db]["NAME"]})'))
            call_command('migrate', database=db, verbosity=0)
            self.stdout.write('  tables created')

            # 2. node registry: the same three rows in every node's database
            for nid, info in settings.NODE_INFO.items():
                NodeRegistry.objects.using(db).update_or_create(node_id=nid, defaults={
                    'institution_name': info['name'], 'institution_type': info['type'],
                    'can_issue': info['can_issue'], 'public_key': public_keys.get(nid, ''),
                    'address': settings.NODE_URLS[nid], 'status': 'Active'})
            self.stdout.write('  node registry filled')

            # 3. ledger: optional reset, then the genesis block
            if opts['reset']:
                LedgerBlock.objects.using(db).all().delete()
                VerificationLog.objects.using(db).all().delete()
                SyncLog.objects.using(db).all().delete()
                self.stdout.write('  ledger and logs emptied')
            if not LedgerBlock.objects.using(db).filter(index=0).exists():
                LedgerBlock.objects.using(db).create(status=LedgerBlock.ACCEPTED, **crypto.genesis_block())
                self.stdout.write('  genesis block created')

            # 4. default users
            roles = [('admin', User.ADMIN), ('verifier', User.VERIFIER)]
            if settings.NODE_INFO[node_id]['can_issue']:
                roles.insert(1, ('issuer', User.ISSUER))
            for prefix, role in roles:
                username = f'{prefix}_{node_id.lower()}'
                if not User.objects.using(db).filter(username=username).exists():
                    u = User(username=username, role=role, first_name=role, last_name=f'Node {node_id}',
                             is_staff=(role == User.ADMIN), is_superuser=(role == User.ADMIN))
                    u.set_password(DEFAULT_PASSWORD)
                    u.save(using=db)
                    self.stdout.write(f'  user {username} created')

        self.stdout.write(self.style.SUCCESS(
            f'\nDone. Default password for every user: {DEFAULT_PASSWORD}\n'
            'Usernames: admin_a, issuer_a, verifier_a, admin_b, issuer_b, verifier_b, admin_c, verifier_c\n'
            'Start each node in its own terminal, for example:\n'
            '  $env:NODE="A"; python manage.py runserver 0.0.0.0:8000'))
