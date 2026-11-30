def session_for(region):
    import boto3

    return boto3.Session(region_name=region)


def client_for(session, service):
    from botocore.config import Config

    return session.client(
        service,
        config=Config(
            connect_timeout=4, read_timeout=8, retries={"total_max_attempts": 3, "mode": "standard"}
        ),
    )
