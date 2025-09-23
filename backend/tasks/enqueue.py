# tasks/enqueue.py
from redis import Redis
from rq import Queue
import os
from config.settings import settings

def enqueue_scan(scan_id: int, payloads: dict):
    redis_url = os.environ.get('REDIS_URL', 'redis://localhost:6379/0')
    conn = Redis.from_url(redis_url)
    q = Queue('securescan', connection=conn)
    # We assume scanner.core.run_scan is importable by worker
    q.enqueue('scanner.core.run_scan', scan_id, payloads)
