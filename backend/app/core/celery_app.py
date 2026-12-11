from celery import Celery
from celery.signals import worker_init

from app.core.config import settings

celery_app = Celery(
    "osint_rce",
    broker=settings.CELERY_BROKER_URL,
    backend=settings.CELERY_RESULT_BACKEND,
    include=[
        "app.tasks.vuln_sync",
        "app.tasks.risk_calculation",
        "app.tasks.osint_scans",
    ],
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_track_started=settings.CELERY_TASK_TRACK_STARTED,
    task_time_limit=settings.CELERY_TASK_TIME_LIMIT,
    worker_prefetch_multiplier=settings.CELERY_WORKER_PREFETCH_MULTIPLIER,
    beat_schedule={
        "sync-nvd-daily": {
            "task": "app.tasks.vuln_sync.sync_nvd_cves",
            "schedule": 86400.0,
            "args": (),
        },
        "calculate-risk-daily": {
            "task": "app.tasks.risk_calculation.calculate_portfolio_risk",
            "schedule": 86400.0,
            "args": (),
        },
    },
)

celery_app.autodiscover_tasks()


@worker_init.connect
def init_worker(**kwargs):
    """Initialize database connection for each worker process."""
    import asyncio
    from app.db.session import init_db_with_retry
    
    try:
        asyncio.run(init_db_with_retry())
    except Exception as e:
        print(f"Failed to initialize database in worker: {e}")


@celery_app.task(bind=True, ignore_result=True)
def debug_task(self):
    print(f"Request: {self.request!r}")
