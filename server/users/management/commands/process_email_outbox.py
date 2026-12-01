import time

from django.core.management.base import BaseCommand
from django.db import close_old_connections

from users.email_outbox import process_due


class Command(BaseCommand):
    help = 'Send queued emails that are due (retries failures with backoff).'

    def add_arguments(self, parser):
        parser.add_argument('--loop', action='store_true', help='Keep running (for a worker process)')
        parser.add_argument('--interval', type=int, default=30, help='Seconds between passes with --loop')

    def handle(self, *args, loop=False, interval=30, **options):
        while True:
            close_old_connections()
            sent, attempted = process_due()
            if attempted or not loop:
                self.stdout.write(f'Email outbox: sent {sent} of {attempted} due')
            if not loop:
                return
            time.sleep(interval)
