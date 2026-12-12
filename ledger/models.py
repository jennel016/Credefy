"""
The five tables in each node's database (Figure 9, Database Schema).
The ledger holds no personal details of the certificate holder (data minimization, RA 10173).
"""
from django.contrib.auth.models import AbstractUser
from django.db import models

from . import crypto


class NodeRegistry(models.Model):
    """Institutions allowed in the permissioned network, with their public keys."""
    node_id = models.CharField(max_length=1, unique=True)          # A, B or C
    institution_name = models.CharField(max_length=150)
    institution_type = models.CharField(max_length=50)
    public_key = models.CharField(max_length=64, blank=True)        # Ed25519 public key, hex
    address = models.CharField(max_length=100)                      # e.g. http://127.0.0.1:8000
    can_issue = models.BooleanField(default=False)
    status = models.CharField(max_length=10, default='Active')      # Active / Inactive
    last_sync = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = 'node_registry'
        ordering = ['node_id']

    def __str__(self):
        return f'Node {self.node_id} – {self.institution_name}'


class User(AbstractUser):
    """Users of one node. Passwords are stored hashed by Django."""
    ADMIN, ISSUER, VERIFIER = 'Administrator', 'Issuer', 'Verifier'
    ROLE_CHOICES = [(ADMIN, ADMIN), (ISSUER, ISSUER), (VERIFIER, VERIFIER)]
    role = models.CharField(max_length=20, choices=ROLE_CHOICES, default=VERIFIER)

    class Meta:
        db_table = 'users'

    @property
    def can_issue(self):
        return self.role in (self.ADMIN, self.ISSUER)

    @property
    def is_node_admin(self):
        return self.role == self.ADMIN


class LedgerBlock(models.Model):
    """This node's copy of the ledger."""
    PENDING, ACCEPTED = 'Pending', 'Accepted'

    index = models.PositiveIntegerField(unique=True)
    ref_no = models.CharField(max_length=50)
    cert_hash = models.CharField(max_length=64, db_index=True)
    signature = models.CharField(max_length=128, blank=True)
    issuer = models.CharField(max_length=10)                         # node id of the issuer
    timestamp = models.CharField(max_length=40)                      # ISO 8601, stored as text so the hash is reproducible
    previous_hash = models.CharField(max_length=64)
    block_hash = models.CharField(max_length=64, unique=True)
    status = models.CharField(max_length=10, default=PENDING)

    class Meta:
        db_table = 'ledger_blocks'
        ordering = ['index']

    def recompute_hash(self):
        return crypto.block_hash(self.index, self.ref_no, self.cert_hash, self.signature,
                                 self.issuer, self.timestamp, self.previous_hash)

    def to_dict(self):
        return {f: getattr(self, f) for f in
                ('index', 'ref_no', 'cert_hash', 'signature', 'issuer', 'timestamp', 'previous_hash', 'block_hash')}

    @property
    def is_genesis(self):
        return self.index == 0


class VerificationLog(models.Model):
    """One row per verification: used for the tamper-detection and verification-time results."""
    VALID, INVALID, UNABLE = 'Valid', 'Invalid', 'Unable to verify'

    user = models.ForeignKey(User, null=True, on_delete=models.SET_NULL)
    ref_no = models.CharField(max_length=50, blank=True)
    hash_attempted = models.CharField(max_length=64)
    block_index = models.IntegerField(null=True, blank=True)
    found_on = models.CharField(max_length=10, blank=True)           # Local, or the peer node id
    result = models.CharField(max_length=20)
    reason = models.CharField(max_length=200, blank=True)
    duration_ms = models.FloatField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = 'verification_logs'
        ordering = ['-created_at']


class SyncLog(models.Model):
    """Every send, receive, reject and catch-up action between nodes."""
    SEND, RECEIVE, REJECT, CATCH_UP, REISSUE = 'Send', 'Receive', 'Reject', 'Catch-up', 'Reissue'

    action = models.CharField(max_length=10)
    peer = models.CharField(max_length=10)
    block_index = models.IntegerField(null=True, blank=True)
    block_hash = models.CharField(max_length=64, blank=True)
    success = models.BooleanField()
    message = models.CharField(max_length=255, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = 'sync_logs'
        ordering = ['-created_at']
