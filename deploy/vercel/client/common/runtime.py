import os


def hosted_on_vercel() -> bool:
    return os.getenv("VERCEL") == "1" and os.getenv("VERCEL_ENV") != "development"
