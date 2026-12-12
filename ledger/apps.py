import os
import sys

from django.apps import AppConfig


class LedgerConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'ledger'

    def ready(self):
        # When a node starts with "runserver", catch up on blocks it missed while it was off.
        # RUN_MAIN is set only in the process that actually serves requests.
        if 'runserver' in sys.argv and (os.environ.get('RUN_MAIN') == 'true' or '--noreload' in sys.argv):
            from .services import startup_sync
            startup_sync()
