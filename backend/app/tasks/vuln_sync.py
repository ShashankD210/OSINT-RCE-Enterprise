from celery import shared_task

from app.services.nvd import sync_nvd_cves


@shared_task(bind=True, max_retries=3, default_retry_delay=300)
def sync_nvd_cves_task(
    self,
    organization_id: str,
    start_date: str = None,
    end_date: str = None,
    severity_filter: list = None,
    keyword_filter: str = None,
):
    import asyncio

    try:
        result = asyncio.run(
            sync_nvd_cves(
                organization_id=organization_id,
                start_date=start_date,
                end_date=end_date,
                severity_filter=severity_filter,
                keyword_filter=keyword_filter,
            )
        )
        return result
    except Exception as exc:
        raise self.retry(exc=exc)
