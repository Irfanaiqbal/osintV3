# One worker on purpose: scan jobs, the queue and rate limits live in process memory.
# Threads handle concurrent SSE streams; keep threads >= MAX_CONCURRENT_REQUESTS * 2 + headroom.
import os
bind = f"0.0.0.0:{os.environ.get('PORT', '5000')}"
workers = 1
worker_class = "gthread"
threads = int(os.environ.get('GUNICORN_THREADS', '32'))
timeout = 150
graceful_timeout = 30
keepalive = 5
